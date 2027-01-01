// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! `session_test.go`, `rejoin_test.go`, `liveness_test.go` and
//! `nolog_test.go` against [`crate::fakesfu`].
//!
//! This engine is a guest alone. An end under [`HOST_IDENTITY`] here is
//! another guest link holding the host's join data: it stands for the Go
//! host, and addresses a guest with `confirm_peer`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use olc_net::link::{DataSink, LinkEvent, OpenedFuture, SinkFuture};
use olc_rtc::peer::{PeerEvent, CLOSE_DRAIN};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::auth::{AuthError, Credentials, Refresh};
use crate::codec::{Frame, Join, Target};
use crate::fakesfu::{self, FakeSfu, SeenChannel, TcpNamed, HOST_IDENTITY};
use crate::pace::SHORT_JOIN;
use crate::peername::peer_name;
use crate::session::{self, Negotiation, Rejoins, Shared};
use crate::testing::{self, Answer, Fake, Step};
use crate::{
    Config, Error, Issue, IssueFuture, Link, HELLO_RUN, MAX_QUEUED_CANDIDATES, MAX_RECONNECTS,
};

const ROOM: &str = testing::ROOM;
const ORIGIN: &str = "https://acme.bitrix24.ru";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_secs(15);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn guest(i: usize) -> String {
    (7_700_771 + i).to_string()
}

fn name_of(sid: &str) -> String {
    peer_name(ROOM, sid)
}

fn host_name() -> String {
    name_of(&format!("PA_{HOST_IDENTITY}"))
}

fn creds(identity: &str, tag: &str, url: &str) -> Credentials {
    Credentials {
        media_url: Zeroizing::new(url.to_owned()),
        room_data: Zeroizing::new(fakesfu::room_data(identity, tag)),
        origin: Zeroizing::new(ORIGIN.to_owned()),
        room: Zeroizing::new(ROOM.to_owned()),
    }
}

// The log. The sink is the process's, so one test holds it at a time.

static LOG_LOCK: Mutex<()> = Mutex::new(());

pub(crate) struct Capture {
    _turn: MutexGuard<'static, ()>,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Capture {
    /// The lines of this thread: a test on a current-thread runtime runs
    /// every task of its session there.
    pub(crate) fn start(verbose: bool) -> Self {
        let turn = lock(&LOG_LOCK);
        let lines: Arc<Mutex<Vec<String>>> = Arc::default();
        let (taken, me) = (lines.clone(), std::thread::current().id());
        olc_net::log::set_sink(Some(Arc::new(move |l: &str| {
            if std::thread::current().id() == me {
                lock(&taken).push(l.to_owned());
            }
        })));
        olc_net::log::set_verbose(verbose);
        Self { _turn: turn, lines }
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        lock(&self.lines).clone()
    }

    fn count(&self, what: &str) -> usize {
        self.lines().iter().filter(|l| l.contains(what)).count()
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        olc_net::log::set_sink(None);
        olc_net::log::set_verbose(false);
    }
}

// One end.

type Answering = Box<dyn FnMut() -> Result<Credentials, AuthError> + Send>;

#[derive(Default)]
struct Provider {
    refreshes: AtomicUsize,
    /// Answers in place of the credentials.
    answer: Mutex<Option<Answering>>,
    /// Makes a refresh wait for ever.
    hang: AtomicBool,
}

struct Sink(mpsc::UnboundedSender<Vec<u8>>);

impl DataSink for Sink {
    fn push<'a>(&'a self, record: &'a mut [u8]) -> SinkFuture<'a> {
        let _ = self.0.send(record.to_vec());
        Box::pin(async {})
    }

    fn push_opened<'a>(&'a self, record: &'a mut [u8]) -> OpenedFuture<'a> {
        let _ = self.0.send(record.to_vec());
        Box::pin(async { true })
    }

    fn verify_opened<'a>(&'a self, _: &'a mut [u8]) -> OpenedFuture<'a> {
        Box::pin(async { true })
    }
}

struct End {
    link: Arc<Link>,
    provider: Arc<Provider>,
    data: mpsc::UnboundedReceiver<Vec<u8>>,
    datagrams: mpsc::UnboundedReceiver<Vec<u8>>,
    events: mpsc::Receiver<LinkEvent>,
}

fn issue_of(provider: &Arc<Provider>, identity: &str, tag: &str, url: &str) -> Issue {
    let provider = provider.clone();
    let (identity, tag, url) = (identity.to_owned(), tag.to_owned(), url.to_owned());
    Arc::new(move || -> IssueFuture {
        provider.refreshes.fetch_add(1, Ordering::AcqRel);
        if provider.hang.load(Ordering::Acquire) {
            return Box::pin(std::future::pending());
        }
        let got = match &mut *lock(&provider.answer) {
            Some(answer) => answer(),
            None => Ok(creds(&identity, &tag, &url)),
        };
        Box::pin(async move { got })
    })
}

fn config(issue: Issue) -> Config {
    Config {
        issue,
        host_ip: Some(LOOPBACK),
        relay_only: false,
        ws_url: None,
        known: Arc::default(),
    }
}

/// A link built but not yet joined, so that a test can set seams first.
fn built(cfg: Config) -> (Arc<Shared>, mpsc::Receiver<()>, mpsc::Receiver<LinkEvent>) {
    let (events, receiver) = mpsc::channel(16);
    let (sh, requests) = Shared::new(cfg, ROOM, events);
    (sh, requests, receiver)
}

async fn started(
    f: &FakeSfu,
    identity: &str,
    tag: &str,
    provider: Arc<Provider>,
    fake_clock: bool,
) -> Result<End, Error> {
    let issue = issue_of(&provider, identity, tag, &f.url());
    let (sh, requests, events) = built(config(issue));
    sh.seams.fake_sleep.store(fake_clock, Ordering::Release);
    let first = creds(identity, tag, &f.url());
    let link = Link::start(sh, requests, first).await?;
    let (data_in, data) = mpsc::unbounded_channel();
    let (datagram_in, datagrams) = mpsc::unbounded_channel();
    link.set_data(Some(Arc::new(Sink(data_in))));
    link.set_datagram(Some(Arc::new(move |b: &mut [u8]| {
        let _ = datagram_in.send(b.to_vec());
    })));
    Ok(End {
        link,
        provider,
        data,
        datagrams,
        events,
    })
}

/// The address of a network that is gone cannot be bound to: a rejoin goes
/// by the one there is.
#[tokio::test(flavor = "multi_thread")]
async fn each_join_takes_the_address_there_is() {
    let Ok(now) = olc_rtc::ice::default_ipv4() else {
        return; // A machine without a network.
    };
    for (named, want) in [(None, now), (Some(LOOPBACK), LOOPBACK)] {
        let f = FakeSfu::start().await;
        let provider = Arc::default();
        let mut cfg = config(issue_of(&provider, "guest", "a", &f.url()));
        cfg.host_ip = named;
        let (sh, _requests, _events) = built(cfg);
        let joining = tokio::spawn({
            let sh = sh.clone();
            let first = creds("guest", "a", &f.url());
            async move { sh.join(Some(first)).await }
        });
        eventually("the call", || sh.current().is_some()).await;
        assert_eq!(sh.current().unwrap().host_ip, want);
        sh.terminate();
        let _ = joining.await;
    }
}

/// A connected end with the fake's channels toward it.
async fn join_with(f: &FakeSfu, identity: &str, tag: &str, fake_clock: bool) -> End {
    let end = started(f, identity, tag, Arc::default(), fake_clock)
        .await
        .unwrap();
    eventually("the channels toward it", || f.subscribed(identity)).await;
    end
}

async fn join(f: &FakeSfu, identity: &str) -> End {
    join_with(f, identity, "a", false).await
}

/// A connected end on a clock that the test moves and whose waits take no
/// time.
async fn clocked(f: &FakeSfu, identity: &str) -> End {
    join_with(f, identity, "a", true).await
}

impl End {
    fn refreshes(&self) -> usize {
        self.provider.refreshes.load(Ordering::Acquire)
    }

    fn advance(&self, d: Duration) {
        *lock(&self.link.sh.seams.skew) += d;
    }

    fn slept(&self) -> Vec<Duration> {
        lock(&self.link.sh.seams.waits).clone()
    }

    fn answer(&self, f: impl FnMut() -> Result<Credentials, AuthError> + Send + 'static) {
        *lock(&self.provider.answer) = Some(Box::new(f));
    }

    async fn next_data(&mut self) -> Vec<u8> {
        tokio::time::timeout(WAIT, self.data.recv())
            .await
            .expect("nothing arrived")
            .unwrap()
    }

    async fn take(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < n {
            out.extend(self.next_data().await);
        }
        out
    }

    async fn event(&mut self) -> LinkEvent {
        tokio::time::timeout(WAIT, self.events.recv())
            .await
            .expect("no event")
            .unwrap()
    }

    /// The reason the session ended for good with.
    async fn ended(&mut self) -> String {
        loop {
            if let LinkEvent::Ended(reason) = self.event().await {
                return reason;
            }
        }
    }

    /// Sends to `peer` once it is in the roster.
    async fn send_to(&self, peer: &str, data: &[u8]) {
        let deadline = Instant::now() + WAIT;
        while self.link.confirm_peer(peer).await.is_err() {
            assert!(Instant::now() < deadline, "no {peer}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.link.send(data).await.unwrap();
    }
}

async fn within(d: Duration, what: &str, ok: impl Fn() -> bool) {
    let deadline = Instant::now() + d;
    while !ok() {
        assert!(Instant::now() < deadline, "no {what} within {d:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn eventually(what: &str, ok: impl Fn() -> bool) {
    within(WAIT, what, ok).await;
}

async fn rejoined(f: &FakeSfu, identity: &str, joins: usize) {
    within(Duration::from_secs(3), "a rejoin", || {
        f.joined(identity) == joins && f.subscribed(identity)
    })
    .await;
}

fn pattern(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 7 + seed) & 0xff) as u8).collect()
}

// The session.

#[tokio::test]
async fn a_host_and_a_guest_carry_bytes_both_ways() {
    let f = FakeSfu::start().await;
    let mut host = join(&f, HOST_IDENTITY).await;
    let mut g = join(&f, &guest(0)).await;
    let (host_id, guest_id) = (host_name(), name_of(&format!("PA_{}", guest(0))));
    assert_eq!(host.link.local_peer_id(), host_id);
    assert_eq!(g.link.local_peer_id(), guest_id);
    g.link.confirm_peer(&host_id).await.unwrap();
    assert!(g.link.peer_seen());
    let big = pattern(1 << 20, 1);
    for chunk in big.chunks(16 << 10) {
        g.link.send(chunk).await.unwrap();
    }
    assert!(
        host.take(big.len()).await == big,
        "the bytes arrived changed"
    );
    host.send_to(&guest_id, b"back").await;
    assert_eq!(g.take(4).await, b"back");
    g.link.send_datagram(b"up").await.unwrap();
    let up = tokio::time::timeout(WAIT, host.datagrams.recv()).await;
    assert_eq!(up.unwrap().unwrap(), b"up");
    host.link.send_datagram(b"down").await.unwrap();
    let down = tokio::time::timeout(WAIT, g.datagrams.recv()).await;
    assert_eq!(down.unwrap().unwrap(), b"down");
    g.link.close().await;
    host.link.close().await;
    assert_eq!(
        g.link.send(b"x").await.unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

/// The tests' fakes: `ws_url` replaces the media server the join names, and
/// the socket carries the same query to it.
#[tokio::test]
async fn a_ws_url_replaces_the_joins_media_server() {
    let f = FakeSfu::start().await;
    let provider = Arc::new(Provider::default());
    let elsewhere = "wss://media.example.test/rtc";
    let mut cfg = config(issue_of(&provider, &guest(0), "a", elsewhere));
    cfg.ws_url = Some(f.url().replacen("wss://", "ws://", 1));
    let (sh, requests, _events) = built(cfg);
    let link = Link::start(sh, requests, creds(&guest(0), "a", elsewhere))
        .await
        .unwrap();
    assert_eq!(f.dials(), 1);
    let (target, _) = f.upgrade_seen().await;
    assert!(
        target.starts_with("/rtc?auto_subscribe=1&sdk=js&"),
        "{target}"
    );
    link.close().await;
}

#[tokio::test]
async fn the_publisher_offers_data_and_no_track() {
    let f = FakeSfu::start().await;
    let _end = join(&f, HOST_IDENTITY).await;
    eventually("two publisher channels", || f.publisher_seen().1.len() == 2).await;
    let (offers, mut channels) = f.publisher_seen();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].matches("m=application").count(), 1);
    assert!(!offers[0].contains("m=audio") && !offers[0].contains("m=video"));
    channels.sort_by(|a, b| a.label.cmp(&b.label));
    let channel = |label: &str, max_retransmits| SeenChannel {
        label: label.into(),
        ordered: true,
        max_retransmits,
    };
    assert_eq!(
        channels,
        [channel("_lossy", Some(0)), channel("_reliable", None)]
    );
}

#[tokio::test]
async fn ten_guests_each_get_their_own_bytes() {
    let f = FakeSfu::start().await;
    let host = join(&f, HOST_IDENTITY).await;
    let mut guests = Vec::new();
    for i in 0..10 {
        guests.push(join(&f, &guest(i)).await);
    }
    for (i, g) in guests.iter().enumerate() {
        host.send_to(&g.link.local_peer_id(), &pattern(4 << 10, i))
            .await;
    }
    for (i, g) in guests.iter_mut().enumerate() {
        assert!(g.take(4 << 10).await == pattern(4 << 10, i), "guest {i}");
        assert!(
            g.data.try_recv().is_err(),
            "guest {i} got more than its own"
        );
    }
}

/// `TestFreshCredentialsAreUsedAndStaleOnesRefreshed`'s place: there are no
/// credentials to grow stale, every join asks and dials at once.
#[tokio::test]
async fn each_join_asks_for_credentials_once() {
    let f = FakeSfu::start().await;
    let provider = Arc::<Provider>::default();
    let issue = issue_of(&provider, HOST_IDENTITY, "a", &f.url());
    let (events, _events) = mpsc::channel(16);
    let link = Link::connect(config(issue), events).await.unwrap();
    assert_eq!(provider.refreshes.load(Ordering::Acquire), 1);
    assert_eq!(f.dials(), 1);
    link.close().await;
}

#[tokio::test]
async fn room_not_found_at_the_upgrade_rejoins_at_once() {
    let f = FakeSfu::start().await;
    f.refuse_upgrades(1, 404);
    let begun = Instant::now();
    let e = started(&f, HOST_IDENTITY, "a", Arc::default(), false)
        .await
        .unwrap();
    assert!(begun.elapsed() < Duration::from_secs(5));
    assert_eq!((e.refreshes(), f.dials()), (1, 2), "one more issue");

    let twice = FakeSfu::start().await;
    twice.refuse_upgrades(2, 404);
    let provider = Arc::<Provider>::default();
    let got = started(&twice, HOST_IDENTITY, "a", provider.clone(), false).await;
    assert_eq!(got.err(), Some(Error::RoomNotFound));
    assert_eq!(provider.refreshes.load(Ordering::Acquire), 1);
    assert_eq!(twice.dials(), 2);
}

#[tokio::test]
async fn peer_name_is_the_same_on_both_ends() {
    let name = host_name();
    assert_eq!(name.len(), 18);
    assert!(name.starts_with("bx") && !name.contains(HOST_IDENTITY));
    let f = FakeSfu::start().await;
    let mut g = join(&f, &guest(0)).await;
    let host = join(&f, HOST_IDENTITY).await;
    g.link.confirm_peer(&name).await.unwrap();
    host.link.send(b"hi").await.unwrap();
    assert_eq!(g.next_data().await, b"hi");
    assert!(g.link.peer_seen());
    assert_eq!(host.link.local_peer_id(), name);
}

#[tokio::test]
async fn the_site_is_said_when_it_changes() {
    let log = Capture::start(false);
    let (sh, _requests, _events) = built(config(issue_of(
        &Arc::default(),
        HOST_IDENTITY,
        "a",
        "wss://media.example.test/rtc",
    )));
    for label in ["media-a-ru02-001", "media-b-ru02-007", "media-a-ru01-001"] {
        sh.note_site(&format!("wss://{label}.example.test/rtc"));
    }
    assert_eq!(log.count("bitrix24: media site ru02"), 1);
    assert_eq!(log.count("bitrix24: media site ru01"), 1);
    assert_eq!(log.count("example"), 0);
}

// Rejoins.

/// A connected end on a fake clock whose refreshes answer `answer`, with its
/// current call just lost.
async fn broken(
    f: &FakeSfu,
    identity: &str,
    answer: impl FnMut() -> Result<Credentials, AuthError> + Send + 'static,
) -> End {
    let e = clocked(f, identity).await;
    e.advance(SHORT_JOIN);
    e.answer(answer);
    e.link.reconnect("test");
    e
}

fn unreachable_error() -> AuthError {
    AuthError::Unreachable("balancer".into())
}

#[tokio::test]
async fn the_rejoins_run_out() {
    let f = FakeSfu::start().await;
    let mut e = broken(&f, HOST_IDENTITY, || Err(unreachable_error())).await;
    assert_eq!(e.ended().await, "reconnect limit reached");
    assert_eq!(e.refreshes(), MAX_RECONNECTS as usize + 1);
    assert!(e.link.send(b"x").await.is_err());
}

#[tokio::test]
async fn a_gone_conference_ends_a_guest_at_the_second_answer() {
    let f = FakeSfu::start().await;
    let mut e = broken(&f, &guest(0), || {
        Err(AuthError::ConferenceGone("the page".into()))
    })
    .await;
    assert_eq!(e.ended().await, "conference gone");
    assert_eq!(e.refreshes(), 2);
}

#[tokio::test]
async fn a_failed_rejoin_is_said_when_its_class_changes() {
    let log = Capture::start(false);
    let f = FakeSfu::start().await;
    let url = f.url();
    let mut tries = 0;
    let e = broken(&f, HOST_IDENTITY, move || {
        tries += 1;
        match tries {
            1..=3 => Err(unreachable_error()),
            4..=5 => Err(AuthError::NoHost("waited".into())),
            _ => Ok(creds(HOST_IDENTITY, "a", &url)),
        }
    })
    .await;
    eventually("a sixth try", || e.refreshes() == 6).await;
    rejoined(&f, HOST_IDENTITY, 2).await;
    e.link.close().await;
    assert_eq!(log.count("bitrix24: rejoin failed"), 2, "{:?}", log.lines());
}

#[tokio::test]
async fn the_same_failure_is_a_warning_once() {
    let log = Capture::start(false);
    let mut rejoins = Rejoins::default();
    for text in ["dial refused", "dial refused", "dial timed out"] {
        rejoins.say_failed(&Error::Other(text.into()));
    }
    assert_eq!(log.count("rejoin failed"), 2, "{:?}", log.lines());
}

#[tokio::test]
async fn a_short_join_waits_before_the_next() {
    let f = FakeSfu::start().await;
    let e = clocked(&f, HOST_IDENTITY).await;
    for i in 0..3 {
        f.live(HOST_IDENTITY).unwrap().send_leave("SERVER_SHUTDOWN");
        rejoined(&f, HOST_IDENTITY, i + 2).await;
    }
    assert_eq!(e.slept(), [1, 2, 4].map(Duration::from_secs));
}

#[tokio::test]
async fn a_join_that_held_or_lost_its_host_does_not_wait() {
    let f = FakeSfu::start().await;
    let held = clocked(&f, HOST_IDENTITY).await;
    let lost = clocked(&f, &guest(0)).await;
    lost.link.confirm_peer(&host_name()).await.unwrap();
    f.participant_gone(HOST_IDENTITY);
    rejoined(&f, &guest(0), 2).await;
    held.advance(SHORT_JOIN);
    f.live(HOST_IDENTITY).unwrap().send_leave("SERVER_SHUTDOWN");
    rejoined(&f, HOST_IDENTITY, 2).await;
    assert_eq!((held.slept(), lost.slept()), (vec![], vec![]));
}

#[tokio::test]
async fn close_ends_a_refresh_in_flight() {
    let f = FakeSfu::start().await;
    let e = clocked(&f, &guest(0)).await;
    e.provider.hang.store(true, Ordering::Release);
    e.link.reconnect("test");
    eventually("a refresh", || e.refreshes() == 1).await;
    tokio::time::timeout(Duration::from_secs(3), e.link.close())
        .await
        .expect("the refresh outlived the session");
}

#[tokio::test]
async fn a_rejoin_does_not_wait_for_the_old_peer_connections() {
    let f = FakeSfu::start().await;
    let e = clocked(&f, HOST_IDENTITY).await;
    *lock(&e.link.sh.seams.close_delay) = Duration::from_millis(800);
    f.live(HOST_IDENTITY).unwrap().close_socket();
    within(Duration::from_secs(1), "a rejoin", || {
        f.joined(HOST_IDENTITY) == 2
    })
    .await;
    eventually("the channels again", || f.subscribed(HOST_IDENTITY)).await;
    let closed = e.link.sh.seams.closed_peers.clone();
    tokio::time::timeout(CLOSE_DRAIN + Duration::from_secs(3), e.link.close())
        .await
        .unwrap();
    assert_eq!(closed.load(Ordering::Acquire), 4, "Close returned early");
}

#[tokio::test]
async fn a_second_join_is_ignored() {
    let f = FakeSfu::start().await;
    let e = join(&f, HOST_IDENTITY).await;
    f.live(HOST_IDENTITY).unwrap().send(&serde_json::json!({
        "join": {"participant": {"identity": HOST_IDENTITY, "sid": "PA_other"}}
    }));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(e.link.local_peer_id(), host_name());
    assert_eq!(f.publisher_seen().0.len(), 1);
}

#[test]
fn queued_candidates_are_capped() {
    let mut neg = Negotiation::default();
    for i in 0..200 {
        let target = [Target::Publisher, Target::Subscriber][i % 2];
        neg.add_remote(
            target,
            "candidate:1 1 udp 2122260223 192.0.2.10 50000 typ host".into(),
        );
    }
    assert_eq!(neg.queued(), MAX_QUEUED_CANDIDATES);
}

#[test]
fn a_join_frame_shows_no_value_of_its_servers() {
    let join = Join {
        ice_servers: vec![crate::codec::IceServer {
            urls: vec!["turn:192.0.2.10:3478".into()],
            username: "u1".into(),
            credential: "c1".into(),
        }],
        ..Join::default()
    };
    let shown = format!("{:?}", Frame::Join(join));
    assert!(
        !shown.contains("192.0.2.10") && !shown.contains("c1"),
        "{shown}"
    );
}

#[tokio::test]
async fn a_bad_signal_says_what_was_bad() {
    let log = Capture::start(true);
    let f = FakeSfu::start().await;
    let _e = join(&f, HOST_IDENTITY).await;
    f.live(HOST_IDENTITY).unwrap().send(&serde_json::json!({
        "answer": {"type": "answer", "sdp": "not a description"}
    }));
    eventually("the cause", || log.count("bitrix24: bad signal: ") == 1).await;
}

/// A host that comes back after the guest stopped saying hello is met at
/// once, and not at the client's next try half a minute later.
#[tokio::test]
async fn a_guest_asks_again_when_somebody_comes() {
    assert!(
        HELLO_RUN > olc_wire::handshake::DEFAULT_TIMEOUT,
        "a newcomer would cut a hello short"
    );
    let f = FakeSfu::start().await;
    let mut e = clocked(&f, &guest(0)).await;
    let asked = |e: &mut End| {
        let mut n = 0;
        while let Ok(event) = e.events.try_recv() {
            n += usize::from(event == LinkEvent::Reconnected);
        }
        n
    };
    let host_sid = |n: usize| {
        let letter = char::from(b'a' + u8::try_from(n - 1).unwrap());
        format!("PA_{HOST_IDENTITY}{letter}")
    };
    // The word of a newcomer follows the roster on the signalling.
    let newcomer = |identity: &str| {
        f.participant_back(identity);
        tokio::time::sleep(Duration::from_millis(300))
    };

    e.advance(HELLO_RUN);
    newcomer(HOST_IDENTITY).await;
    assert_eq!(asked(&mut e), 0, "before any host has answered");
    e.link.confirm_peer(&name_of(&host_sid(1))).await.unwrap();
    e.link.reset_peer();
    newcomer(HOST_IDENTITY).await;
    assert_eq!(asked(&mut e), 1, "after the hello");
    newcomer(HOST_IDENTITY).await;
    assert_eq!(asked(&mut e), 0, "while the next hello runs");
    e.advance(HELLO_RUN);
    e.link.confirm_peer(&name_of(&host_sid(3))).await.unwrap();
    newcomer(&guest(1)).await;
    assert_eq!(asked(&mut e), 0, "with a host confirmed");
    e.link.reset_peer();
    e.link.sh.current().unwrap().fail(Error::Asked);
    newcomer(&guest(2)).await;
    assert_eq!(asked(&mut e), 0, "on a call that has failed");
}

/// How often the client was told to say hello since the last look.
fn asks(e: &mut End) -> usize {
    let mut n = 0;
    while let Ok(event) = e.events.try_recv() {
        n += usize::from(event == LinkEvent::Reconnected);
    }
    n
}

/// A guest that has met a host and lost it, `into` after its join: inside the
/// hello the join started.
async fn lost_its_host(f: &FakeSfu, into: Duration) -> End {
    let mut e = clocked(f, &guest(0)).await;
    f.participant_back(HOST_IDENTITY);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let host = name_of(&format!("PA_{HOST_IDENTITY}a"));
    e.link.confirm_peer(&host).await.unwrap();
    e.link.reset_peer();
    assert_eq!(asks(&mut e), 0);
    e.advance(into);
    e
}

/// Thirteen seconds into a hello: three are left of [`HELLO_RUN`].
const LATE: Duration = Duration::from_secs(13);

/// A host that joins in a hello's last seconds is missed by the hello, its
/// channel not yet up: it is asked for when the window ends.
#[tokio::test]
async fn a_newcomer_late_in_a_hello_is_asked_for_at_the_windows_end() {
    let f = FakeSfu::start().await;
    let mut e = lost_its_host(&f, LATE).await;
    f.participant_back(HOST_IDENTITY);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(asks(&mut e), 0, "while the hello runs");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(asks(&mut e), 1, "at the window's end");
}

#[tokio::test]
async fn a_confirm_cancels_the_held_ask() {
    let f = FakeSfu::start().await;
    let mut e = lost_its_host(&f, LATE).await;
    f.participant_back(HOST_IDENTITY);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let host = name_of(&format!("PA_{HOST_IDENTITY}b"));
    e.link.confirm_peer(&host).await.unwrap();
    // Its session lost again before the window ends: that is its client's
    // to redo.
    e.link.reset_peer();
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert_eq!(asks(&mut e), 0);
}

#[tokio::test]
async fn ten_newcomers_are_one_ask() {
    let f = FakeSfu::start().await;
    let mut e = lost_its_host(&f, LATE).await;
    for n in 1..=10 {
        f.participant_back(&guest(n));
    }
    tokio::time::sleep(Duration::from_millis(4000)).await;
    assert_eq!(asks(&mut e), 1);
}

#[tokio::test]
async fn a_rejoin_drops_the_held_ask() {
    let f = FakeSfu::start().await;
    let mut e = lost_its_host(&f, LATE).await;
    f.participant_back(HOST_IDENTITY);
    tokio::time::sleep(Duration::from_millis(300)).await;
    e.link.reconnect("asked");
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert_eq!(asks(&mut e), 1, "the rejoin's own word, and no other");
}

#[tokio::test]
async fn a_held_ask_ends_with_the_session() {
    let f = FakeSfu::start().await;
    let e = lost_its_host(&f, LATE).await;
    f.participant_back(HOST_IDENTITY);
    tokio::time::sleep(Duration::from_millis(300)).await;
    tokio::time::timeout(Duration::from_secs(1), e.link.close())
        .await
        .expect("close waited out the held ask");
}

// The ends of a call.

#[tokio::test]
async fn each_end_of_the_call_rejoins() {
    let log = Capture::start(false);
    for reason in ["socket closed", "leave", "signal silent", "peer closed"] {
        let f = FakeSfu::start().await;
        if reason == "signal silent" {
            f.timing(5, 1);
            f.chatter();
        }
        let e = join(&f, HOST_IDENTITY).await;
        let conn = f.live(HOST_IDENTITY).unwrap();
        match reason {
            "socket closed" => conn.close_socket(),
            "leave" => conn.send_leave("SERVER_SHUTDOWN"),
            "signal silent" => conn.go_silent(),
            _ => conn.close_peers(),
        }
        within(Duration::from_secs(4), reason, || {
            f.joined(HOST_IDENTITY) >= 2
        })
        .await;
        assert!(
            log.lines()
                .iter()
                .any(|l| l.ends_with(&format!("bitrix24: rejoining: {reason}"))),
            "no {reason:?}: {:?}",
            log.lines()
        );
        e.link.close().await;
    }
}

/// ICE that fails under a live socket. The peer's word of it is fed to the
/// call's event loop: the fake cannot stop answering ICE alone.
#[tokio::test]
async fn a_failed_ice_rejoins() {
    let log = Capture::start(false);
    let f = FakeSfu::start().await;
    let e = join(&f, HOST_IDENTITY).await;
    let call = e.link.sh.current().unwrap();
    let (events, receiver) = mpsc::channel(1);
    let (peer, ..) = call.plane.publisher().unwrap();
    events.send(PeerEvent::Failed("test".into())).await.unwrap();
    // The sender stays: a failed peer's driver runs on until it is closed.
    tokio::spawn(session::run_peer(
        e.link.sh.clone(),
        call,
        peer,
        receiver,
        Target::Publisher,
    ));
    rejoined(&f, HOST_IDENTITY, 2).await;
    assert_eq!(log.count("bitrix24: rejoining: ice failed"), 1);
}

#[tokio::test]
async fn pongs_keep_a_silent_room_alive() {
    let f = FakeSfu::start().await;
    f.timing(1, 2);
    let _e = join(&f, HOST_IDENTITY).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(f.joined(HOST_IDENTITY), 1);
}

#[tokio::test]
async fn a_leave_on_a_replaced_socket_is_ignored() {
    let f = FakeSfu::start().await;
    let e = join(&f, HOST_IDENTITY).await;
    let first = e.link.sh.current().unwrap();
    f.live(HOST_IDENTITY).unwrap().close_socket();
    rejoined(&f, HOST_IDENTITY, 2).await;
    e.link.sh.on_leave(&first, "SIGNALING_SESSION_REPLACED");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(f.joined(HOST_IDENTITY), 2);
}

#[tokio::test]
async fn a_guest_rejoins_when_its_host_leaves() {
    let f = FakeSfu::start().await;
    let host = join(&f, HOST_IDENTITY).await;
    let g = join(&f, &guest(0)).await;
    eventually("the host in the roster", || {
        g.link.sh.current().unwrap().plane.has_remote()
    })
    .await;
    g.link.confirm_peer(&host_name()).await.unwrap();
    f.participant_gone(&guest(1));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!((g.refreshes(), host.refreshes()), (0, 0));
    f.participant_gone(HOST_IDENTITY);
    within(Duration::from_millis(500), "a refresh", || {
        g.refreshes() == 1
    })
    .await;
}

#[tokio::test]
async fn a_host_back_under_a_new_sid_is_one_rejoin() {
    let f = FakeSfu::start().await;
    let _host = join(&f, HOST_IDENTITY).await;
    let g = join(&f, &guest(0)).await;
    g.link.confirm_peer(&host_name()).await.unwrap();
    f.participant_back(HOST_IDENTITY);
    rejoined(&f, &guest(0), 2).await;
    f.live(&guest(0))
        .unwrap()
        .send_left(HOST_IDENTITY, &format!("PA_{HOST_IDENTITY}"));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(f.joined(&guest(0)), 2);
}

#[tokio::test]
async fn a_guest_that_rejoins_is_a_new_peer_of_the_host() {
    let f = FakeSfu::start().await;
    let mut host = join(&f, HOST_IDENTITY).await;
    let mut g = join(&f, &guest(0)).await;
    let before = name_of(&format!("PA_{}", guest(0)));
    let after = name_of(&format!("PA_{}b", guest(0)));
    host.send_to(&before, b"x").await;
    assert_eq!(g.take(1).await, b"x");
    g.link.confirm_peer(&host_name()).await.unwrap();
    // The host confirmed the guest, which is about to leave: nothing of that
    // is a host leaving.
    host.link.reset_peer();
    f.live(&guest(0)).unwrap().close_socket();
    rejoined(&f, &guest(0), 2).await;
    eventually("the lanes", || g.link.can_send()).await;
    host.send_to(&after, b"welcome back").await;
    assert_eq!(g.take(12).await, b"welcome back");
    g.link.send(b"again").await.unwrap();
    assert_eq!(host.take(5).await, b"again");
    assert!(host.link.confirm_peer(&before).await.is_err() || !host.link.peer_seen());
}

#[tokio::test]
async fn two_hosts_with_one_pair_step_back() {
    let f = FakeSfu::start().await;
    let _first = join_with(&f, HOST_IDENTITY, "a", false).await;
    let _second = join_with(&f, HOST_IDENTITY, "b", false).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let a = f.replacements(&fakesfu::room_data(HOST_IDENTITY, "a"));
    let b = f.replacements(&fakesfu::room_data(HOST_IDENTITY, "b"));
    assert!(a <= 3 && b <= 3 && a + b >= 2, "replaced {a} and {b} times");
}

#[tokio::test]
async fn dropping_the_link_leaves_the_conference() {
    let f = FakeSfu::start().await;
    let e = join(&f, HOST_IDENTITY).await;
    let conn = f.live(HOST_IDENTITY).unwrap();
    drop(e);
    eventually("the socket's end", || f.live(HOST_IDENTITY).is_none()).await;
    drop(conn);
}

// A network without UDP reaches the media server over TCP.

/// Both peer connections dial the server's passive TCP candidate, named in
/// its descriptions or trickled.
#[tokio::test]
async fn the_servers_tcp_candidate_is_dialled() {
    for named in [TcpNamed::InSdp, TcpNamed::Trickled] {
        let listener = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let f = FakeSfu::start().await;
        f.tcp_candidate(listener.local_addr().unwrap(), named);
        let _e = join(&f, HOST_IDENTITY).await;
        let mut held = Vec::new();
        while held.len() < 2 {
            let got = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
            held.push(got.unwrap_or_else(|_| panic!("{named:?}: {} dialled", held.len())));
        }
    }
}

// Nothing is named.

/// What no line and no error may hold.
const NAMED: [&str; 14] = [
    "acme",
    "abcd1234",
    "9301357",
    "86420975",
    "770077",
    "0123456789abcdef0123456789abcdef",
    "eyJ",
    "cm9vbS1kYXRh",
    "media.example.test",
    "0f0f0f0f",
    "127.0.0.1",
    "192.0.2.10",
    "turn.example.test",
    "PA_",
];

/// A conference whose balancer sends a guest to `media`.
async fn portal(identity: &str, media: &str) -> Fake {
    let fake = Fake::start().await;
    let body = format!(
        r#"{{"result":{{"roomData":"{}","mediaServerUrl":"{media}"}}}}"#,
        fakesfu::room_data(identity, "a")
    );
    fake.queue(Step::Balancer, vec![Answer::new(200, body)]);
    fake
}

fn guest_of(fake: &Fake) -> Refresh {
    fake.guest("Guest")
}

/// An end that joins through the real way in, on the fake portal.
async fn through_the_portal(fake: &Fake) -> (Arc<Link>, mpsc::UnboundedReceiver<Vec<u8>>) {
    let (events, _events) = mpsc::channel(16);
    let cfg = config(crate::refresher(guest_of(fake)));
    let link = Link::connect(cfg, events).await.unwrap();
    let (data_in, data) = mpsc::unbounded_channel();
    link.set_data(Some(Arc::new(Sink(data_in))));
    (link, data)
}

/// Join, 64 KiB each way, a rejoin, close.
async fn whole_session() {
    let f = FakeSfu::start().await;
    f.ice_servers(vec![
        serde_json::json!({"urls": ["turn:192.0.2.10:3478?transport=udp"],
            "username": "u1", "credential": "c1"}),
        serde_json::json!({"urls": ["turns:turn.example.test:443?transport=tcp"],
            "username": "u1", "credential": "c1"}),
    ]);
    let (as_host, as_guest) = (
        portal(HOST_IDENTITY, &f.url()).await,
        portal(&guest(0), &f.url()).await,
    );
    let (host, mut to_host) = through_the_portal(&as_host).await;
    eventually("the channels toward the host", || {
        f.subscribed(HOST_IDENTITY)
    })
    .await;
    let (g, mut to_guest) = through_the_portal(&as_guest).await;
    eventually("the channels toward the guest", || f.subscribed(&guest(0))).await;
    for _ in 0..4 {
        g.send(&pattern(16 << 10, 1)).await.unwrap();
    }
    let mut got = 0;
    while got < 64 << 10 {
        got += to_host.recv().await.unwrap().len();
    }
    host.confirm_peer(&name_of(&format!("PA_{}", guest(0))))
        .await
        .unwrap();
    host.send(b"back").await.unwrap();
    assert_eq!(to_guest.recv().await.unwrap(), b"back");
    host.reset_peer();
    host.reconnect("forced by acme.bitrix24.ru at 192.0.2.10");
    within(Duration::from_secs(10), "a rejoin", || {
        f.joined(HOST_IDENTITY) == 2 && f.subscribed(HOST_IDENTITY)
    })
    .await;
    // Long enough for ICE to have said what it thinks of the servers.
    tokio::time::sleep(Duration::from_secs(1)).await;
    g.close().await;
    host.close().await;
}

/// Each way a join fails, by name.
async fn failures() -> Vec<(&'static str, Error)> {
    let mut out = Vec::new();
    let f = FakeSfu::start().await;
    let run = |name, cfg: Config| {
        let (events, _events) = mpsc::channel(16);
        async move {
            let got = tokio::time::timeout(Duration::from_secs(2), Link::connect(cfg, events));
            match got.await {
                Ok(Err(e)) => (name, e),
                // The wait for a host is the caller's to end.
                Err(_) => (name, Error::JoinTimeout),
                Ok(Ok(_)) => panic!("{name}: joined"),
            }
        }
    };
    for (name, step, status) in [
        ("page 404", Step::Page, 404),
        ("the balancer's 403", Step::Balancer, 403),
    ] {
        let fake = portal(&guest(0), &f.url()).await;
        fake.queue(step, vec![Answer::new(status, "no")]);
        out.push(run(name, config(crate::refresher(guest_of(&fake)))).await);
    }
    let fake = portal(&guest(0), &f.url()).await;
    fake.queue(
        Step::Call,
        vec![Answer::new(
            200,
            r#"{"status":"success","data":{"success":false}}"#,
        )],
    );
    out.push(run("no host", config(crate::refresher(guest_of(&fake)))).await);
    let nowhere = Refresh::new("https://acme.bitrix24.ru/video/abcd1234", "Guest", || {
        "Guest".into()
    })
    .unwrap()
    .with_endpoints(
        "http://acme.bitrix24.invalid",
        "http://acme.bitrix24.invalid",
    );
    out.push(run("the portal's DNS", config(crate::refresher(nowhere))).await);
    f.refuse_upgrades(2, 404);
    let fake = portal(&guest(0), &f.url()).await;
    out.push(
        run(
            "the upgrade's 404",
            config(crate::refresher(guest_of(&fake))),
        )
        .await,
    );
    let fake = portal(&guest(0), "wss://127.0.0.1:1/rtc").await;
    out.push(
        run(
            "the media server's dial",
            config(crate::refresher(guest_of(&fake))),
        )
        .await,
    );
    out
}

/// A call whose media server names a TCP candidate nothing answers at: both
/// peer connections dial it and give up.
#[cfg(target_os = "linux")]
async fn a_tcp_dial_times_out() {
    let (listener, _held) = unanswering(LOOPBACK).await;
    let f = FakeSfu::start().await;
    f.tcp_candidate(listener.local_addr().unwrap(), TcpNamed::InSdp);
    let e = join(&f, HOST_IDENTITY).await;
    tokio::time::sleep(olc_net::net::DIAL_TIMEOUT + Duration::from_secs(1)).await;
    e.link.close().await;
}

/// A listener at `ip` whose queue is full, so that a further dial hears
/// nothing (Linux); with it what fills the queue.
#[cfg(target_os = "linux")]
async fn unanswering(ip: IpAddr) -> (tokio::net::TcpListener, Vec<tokio::net::TcpStream>) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((ip, 0).into()).unwrap();
    let listener = socket.listen(0).unwrap();
    let at = listener.local_addr().unwrap();
    let mut held = Vec::new();
    while held.len() < 8 {
        let dial = tokio::net::TcpStream::connect(at);
        match tokio::time::timeout(Duration::from_millis(300), dial).await {
            Ok(Ok(s)) => held.push(s),
            _ => return (listener, held),
        }
    }
    panic!("the queue did not fill");
}

#[tokio::test]
async fn no_log_line_names_the_portal_the_conference_or_a_token() {
    let log = Capture::start(true);
    whole_session().await;
    #[cfg(target_os = "linux")]
    a_tcp_dial_times_out().await;
    let mut errors = Vec::new();
    for (name, e) in failures().await {
        olc_net::info!("{name}: {e}");
        errors.push(format!("{e} {e:?}"));
    }
    let lines = log.lines();
    assert!(lines.iter().any(|l| l.contains("bitrix24: ")));
    assert!(lines.iter().any(|l| l.contains("ICE connected over a")));
    assert!(lines.iter().any(|l| l.contains(" tls: ALPN ")));
    #[cfg(target_os = "linux")]
    assert!(lines
        .iter()
        .any(|l| l.contains("ice tcp") && l.contains("dial")));
    for line in lines.iter().chain(&errors) {
        for name in NAMED {
            assert!(!line.contains(name), "{name:?} is named in: {line}");
        }
    }
}

/// The media server's first address takes the socket's hello and says
/// nothing: the next is dialled after four seconds, inside the join.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_silent_media_address_is_left_for_another() {
    let f = FakeSfu::start().await;
    let at = f.url();
    let authority = at
        .trim_start_matches("wss://")
        .trim_end_matches("/rtc")
        .to_owned();
    let port: u16 = authority.rsplit(':').next().unwrap().parse().unwrap();
    let silent = testing::front(port, 0, testing::Mute::Hello).await;
    let provider = Arc::new(Provider::default());
    let cfg = config(issue_of(&provider, &guest(0), "a", &at));
    cfg.known.fix(&authority, &[testing::FRONT, LOOPBACK]);
    let (events, _events) = mpsc::channel(16);
    let began = Instant::now();
    let link = tokio::time::timeout(Duration::from_secs(9), Link::connect(cfg, events))
        .await
        .expect("the join waited on the silent address")
        .unwrap();
    assert!(began.elapsed() < Duration::from_secs(6));
    assert_eq!(silent.load(Ordering::Acquire), 1);
    assert_eq!(f.dials(), 1);
    link.close().await;
}
