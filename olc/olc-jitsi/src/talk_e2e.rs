// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Whole Kontur Talk sessions against the in-crate fake (the join's fake
//! Prosody and Jicofo over a real WebSocket, which `session_e2e` drives for
//! plain Jitsi): a session whose credentials carry a signalling URL, joined
//! through the fake standing in for the space's host, with an issuer that
//! counts the refreshes the session asks for. Only made-up names: space
//! `acme`, host `acme.ktalk.ru`, tokens `tok-<n>123456789abcdef`,
//! conferences `abcdefghijkl_<64 hex>`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;

use crate::join::tests::{fake_with, AfterJoin, Fake, Opts};
use crate::join::JoinConfig;
use crate::reissue::Refresh;
use crate::relaywin::default_timing;
use crate::seq::FrameMode;
use crate::session::{RejoinTimes, Session, SessionConfig};
use crate::signal::Credentials;
use zeroize::Zeroizing;

/// The space's host.
pub(crate) const HOST: &str = "acme.ktalk.ru";

/// The first token and conference, as the guest's first issue gives them.
pub(crate) const TOKEN0: &str = "tok-0123456789abcdef";

/// The conference id of issue `n` (`n` 0 is the first, `{n:064x}` after it).
pub(crate) fn conference(n: usize) -> String {
    if n == 0 {
        format!("abcdefghijkl_{}", "0123456789abcdef".repeat(4))
    } else {
        format!("abcdefghijkl_{n:064x}")
    }
}

/// The token of issue `n`.
pub(crate) fn token(n: usize) -> String {
    if n == 0 {
        TOKEN0.to_owned()
    } else {
        format!("tok-{n}123456789abcdef")
    }
}

/// The signalling URL of issue `n`.
pub(crate) fn signal_url(n: usize) -> String {
    format!(
        "wss://{HOST}/jitsi/xmpp-websocket?sessionToken={}",
        token(n)
    )
}

/// The query a join over issue `n` dials with.
pub(crate) fn query(n: usize) -> String {
    format!("sessionToken={}&room={}", token(n), conference(n))
}

/// Stands in for the layer above's refresh: each call issues the next
/// token and conference (issue 2, 3, ...; the session's own is issue 0), and
/// can be held until released.
#[derive(Default)]
pub(crate) struct Issuer {
    calls: AtomicUsize,
    hold: Mutex<Option<Arc<Notify>>>,
}

impl Issuer {
    pub(crate) fn new() -> Arc<Self> {
        Arc::default()
    }

    /// How many times it was asked.
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// From now on a call waits for the gate (`notify_one`).
    pub(crate) fn hold(&self) -> Arc<Notify> {
        let gate = Arc::new(Notify::new());
        *self.hold.lock().unwrap_or_else(PoisonError::into_inner) = Some(gate.clone());
        gate
    }

    /// The refresh closure over this issuer.
    pub(crate) fn refresh(self: &Arc<Self>) -> Refresh {
        let me = self.clone();
        Arc::new(move || {
            let me = me.clone();
            Box::pin(async move {
                let n = me.calls.fetch_add(1, Ordering::SeqCst) + 2;
                let gate = me
                    .hold
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let Some(g) = gate {
                    g.notified().await;
                }
                Ok(Credentials {
                    host: Zeroizing::new(HOST.to_owned()),
                    room: Zeroizing::new(conference(n)),
                    signal: Zeroizing::new(signal_url(n)),
                    frame: "seq1".to_owned(),
                })
            })
        })
    }
}

/// A fake that serves the docker-jitsi-meet domain a signal session
/// is given, and has no config.js.
pub(crate) async fn fake(opts: Opts) -> Fake {
    fake_with(Vec::new(), "meet.jitsi", opts).await
}

/// What a connected session reports.
pub(crate) struct Reports {
    pub(crate) ended: Arc<Mutex<Vec<String>>>,
    pub(crate) reconnected: Arc<AtomicUsize>,
    /// What the peer sent, in order.
    pub(crate) data: Arc<Mutex<Vec<Vec<u8>>>>,
}

/// Short waits for a rejoin that finds nobody: the offer after a rejoin and
/// after a full reconnect.
pub(crate) fn quick_times() -> RejoinTimes {
    RejoinTimes {
        join: Duration::from_secs(10),
        reinitiate: Duration::from_millis(200),
        full: Duration::from_millis(200),
    }
}

/// The session's join config: Talk's signalling URL (issue 0), the fake as
/// the host behind it.
pub(crate) fn join_config(f: &Fake) -> JoinConfig {
    let mut j = JoinConfig::new(HOST, &conference(0), "olcrtc", Duration::from_secs(20));
    j.signal = Some(signal_url(0));
    j.ws_url = Some(format!("ws://{}/xmpp-websocket", f.addr));
    j
}

/// A Talk session over `f`, refreshing through `refresh`.
pub(crate) async fn connect(
    f: &Fake,
    refresh: Option<Refresh>,
    times: RejoinTimes,
) -> (Session, Reports) {
    connect_with(f, refresh, times, false).await
}

/// [`connect`] as a client that takes only its confirmed peer's frames
/// (`targeted`), the kind that watches the room for its server.
pub(crate) async fn connect_with(
    f: &Fake,
    refresh: Option<Refresh>,
    times: RejoinTimes,
    targeted: bool,
) -> (Session, Reports) {
    let reports = Reports {
        ended: Arc::default(),
        reconnected: Arc::default(),
        data: Arc::default(),
    };
    let (e, r, d) = (
        reports.ended.clone(),
        reports.reconnected.clone(),
        reports.data.clone(),
    );
    let session = Session::connect(SessionConfig {
        join: join_config(f),
        host_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        relay_only: false,
        require_targeted_peer: targeted,
        on_data: Arc::new(move |b| {
            d.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(b.to_vec());
        }),
        on_data_async: None,
        on_ended: Arc::new(move |why| {
            e.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(why.to_owned());
        }),
        on_reconnected: Arc::new(move || {
            r.fetch_add(1, Ordering::SeqCst);
        }),
        times,
        timing: default_timing(),
        frame: FrameMode::Sequenced,
        refresh,
    })
    .await
    .expect("the join");
    (session, reports)
}

/// The queries the fake's upgrades carried, in order.
pub(crate) fn queries(f: &Fake) -> Vec<String> {
    f.seen
        .lock()
        .unwrap()
        .upgrades
        .iter()
        .map(|head| {
            let line = head.lines().next().unwrap_or("");
            let target = line.split(' ').nth(1).unwrap_or("");
            target.split_once('?').map_or("", |(_, q)| q).to_owned()
        })
        .collect()
}

/// How many upgrades the fake has seen.
pub(crate) fn upgrades(f: &Fake) -> usize {
    f.seen.lock().unwrap().upgrades.len()
}

/// Whether connection `index` has said a stanza holding `words`.
pub(crate) fn said(f: &Fake, index: usize, words: &str) -> bool {
    let s = f.seen.lock().unwrap();
    s.said
        .get(index)
        .is_some_and(|v| v.iter().any(|t| t.contains(words)))
}

/// Whether connection `index`'s client is an occupant of the room.
pub(crate) fn occupant(f: &Fake, index: usize) -> bool {
    f.seen
        .lock()
        .unwrap()
        .occupants
        .get(index)
        .copied()
        .unwrap_or(false)
}

pub(crate) use crate::session_e2e::{initiate, jvb, until, Pool};

/// A Jicofo that offers a bridge peer's offer each time a client joins; the
/// peers are in the pool, in the order of the joins. A test that does not
/// play the bridge leaves every setup waiting for its data channel.
pub(crate) async fn offering() -> (Fake, Pool) {
    offering_with(None).await
}

/// The TURN services of an extdisco answer: one per host, over UDP.
pub(crate) fn turn_services(hosts: &[&str]) -> String {
    hosts
        .iter()
        .map(|h| {
            format!(
                "<service type='turn' host='{h}' port='3478' transport='udp' username='u' password='p'/>"
            )
        })
        .collect()
}

/// The options of a Jicofo that offers a new bridge peer's offer at each
/// join, with the answer's TURN services when `services` names them.
fn offering_opts(pool: &Pool, services: Option<String>) -> Opts {
    let p2 = pool.clone();
    let after: AfterJoin = Arc::new(move || {
        let j = jvb();
        let st = initiate(&j.offer);
        p2.lock().unwrap().push(Some(j));
        vec![st]
    });
    Opts {
        after_join: Some(after),
        turn: false,
        services,
        ..Opts::default()
    }
}

/// [`offering`] whose services answer is `services`.
pub(crate) async fn offering_with(services: Option<String>) -> (Fake, Pool) {
    let pool: Pool = Arc::default();
    let f = fake(offering_opts(&pool, services)).await;
    (f, pool)
}

/// [`offering_with`] for a plain session: the fake also serves config.js.
pub(crate) async fn offering_plain(services: Option<String>) -> (Fake, Pool) {
    let pool: Pool = Arc::default();
    let f = fake_with(
        vec![
            (
                200,
                "application/javascript",
                crate::session_e2e::DOCKER.into()
            );
            20
        ],
        "meet.jitsi",
        offering_opts(&pool, services),
    )
    .await;
    (f, pool)
}

/// A plain Jitsi session over `f` (no signalling URL).
pub(crate) async fn connect_plain(f: &Fake, times: RejoinTimes) -> Session {
    let mut join = JoinConfig::new(
        "web.example",
        "secret-room",
        "olcrtc",
        Duration::from_secs(20),
    );
    join.config_base = Some(format!("http://{}", f.addr));
    join.ws_url = Some(format!("ws://{}/xmpp-websocket", f.addr));
    Session::connect(SessionConfig {
        join,
        host_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        relay_only: false,
        require_targeted_peer: false,
        on_data: Arc::new(|_| {}),
        on_data_async: None,
        on_ended: Arc::new(|_| {}),
        on_reconnected: Arc::new(|| {}),
        times,
        timing: default_timing(),
        frame: FrameMode::Plain,
        refresh: None,
    })
    .await
    .expect("the join")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{decode_raw, endpoint_message, parse_seq_frame, SeqFrame, SeqKind};
    use crate::session_e2e::{accept_of, serve_bridge, serve_silent_bridge, take_jvb, Side};
    use crate::testlog::Capture;
    use crate::turnhosts::DIRECT_PAIR_LOG;

    const SERVER: u32 = 0xb0b0_b0b0;

    /// Reads the client's frames until a numbered data frame carries `want`;
    /// its (sender epoch, receiver epoch, number).
    async fn expect_numbered(side: &mut Side, want: &[u8]) -> (u32, u32, u32) {
        for _ in 0..100 {
            let m = tokio::time::timeout(Duration::from_secs(5), side.frames.recv())
                .await
                .expect("no frame from the client in 5 s")
                .expect("the bridge's queue ended");
            let raw = decode_raw(&m).expect("a raw payload");
            let f = parse_seq_frame(&raw).expect("a numbered frame, never OLR1");
            assert_eq!(f.kind, SeqKind::Data);
            if f.body == want {
                return (f.sender_epoch, f.receiver_epoch, f.seq);
            }
            assert_eq!(f.seq, 0, "only an announce goes unnumbered");
            assert!(f.body.is_empty());
        }
        panic!("the client's frame {want:?} did not reach the bridge");
    }

    /// Says `data` as if the server (another endpoint) sent it, numbered.
    fn say_numbered(side: &Side, receiver: u32, seq: u32, data: &[u8]) {
        let frame = crate::frame::encode_seq_frame(&SeqFrame {
            kind: SeqKind::Data,
            sender_epoch: SERVER,
            receiver_epoch: receiver,
            seq,
            body: data,
        })
        .unwrap();
        let json = endpoint_message("", &frame)
            .replace("\"to\":\"\"", "\"to\":\"\",\"from\":\"srv00001\"");
        let id = side.chan.lock().unwrap().expect("the channel's id");
        assert!(side.peer.write(id, false, json.as_bytes()).unwrap());
    }

    /// A whole Talk session over the fake: the join through the signalling
    /// URL, the bridge, numbered frames both ways.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_talk_session_carries_both_ways_over_the_fake() {
        let (f, pool) = offering().await;
        let (session, r) = connect(&f, None, RejoinTimes::default()).await;
        assert!(
            queries(&f)[0] == query(0) && f.seen.lock().unwrap().config.is_empty(),
            "the join went through the signalling URL"
        );
        let accept = accept_of(&f, 0).await;
        let mut side = serve_bridge(take_jvb(&pool, 0), &accept).await;
        until("the bridge to open", || session.can_send()).await;
        let local = session.bridge().local_epoch();

        // Out: numbered in the order they go, under receiver 0 while the
        // server is unknown.
        session.send(b"world").await.unwrap();
        session.send(b"again").await.unwrap();
        assert_eq!(expect_numbered(&mut side, b"world").await, (local, 0, 1));
        assert_eq!(expect_numbered(&mut side, b"again").await, (local, 0, 2));

        // In: the server's numbered frames reach the layer above.
        say_numbered(&side, local, 1, b"hello from the server");
        say_numbered(&side, local, 2, b"and more");
        until("the server's data", || r.data.lock().unwrap().len() >= 2).await;
        assert_eq!(
            r.data.lock().unwrap().as_slice(),
            [b"hello from the server".to_vec(), b"and more".to_vec()]
        );
        assert!(session.peer_seen());

        // The server is known now: the next frame is for its epoch, and the
        // numbering restarts under the new pair.
        session.send(b"third").await.unwrap();
        assert_eq!(
            expect_numbered(&mut side, b"third").await,
            (local, SERVER, 1)
        );
        assert!(r.ended.lock().unwrap().is_empty());
        assert_eq!(upgrades(&f), 1, "no rejoin");
        session.close().await;
    }

    const TWO_HOSTS: [&str; 2] = ["127.0.0.1", "127.0.0.2"];
    const FIRST: &str = "turn:127.0.0.1:3478?transport=udp";
    const SECOND: &str = "turn:127.0.0.2:3478?transport=udp";
    const STUN: &str = "stun:stun.example:3478";

    /// Waits for the `n`th setup to offer its servers; they are returned
    /// for every setup so far.
    async fn offered(session: &Session, n: usize) -> Vec<Vec<String>> {
        until("the setups", || session.offered_for_test().len() >= n).await;
        session.offered_for_test()
    }

    /// Ends the attempt that is waiting for its bridge: its peer connection
    /// is closed, the setup fails and the session sets up again.
    fn end_attempt(session: &Session) {
        session
            .last_peer_for_test()
            .expect("a peer connection")
            .close();
    }

    /// Waits for connection `n` (0 the first) to be answered: its setup is
    /// then waiting for the bridge, which these tests never open.
    async fn answered(f: &Fake, n: usize) {
        until("the answer", || said(f, n, "session-accept")).await;
    }

    fn lines_with(lines: &[String], words: &str) -> Vec<String> {
        lines
            .iter()
            .filter(|l| l.contains(words))
            .cloned()
            .collect()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_plain_session_offers_every_turn_server() {
        let (f, _pool) = offering_plain(Some(turn_services(&TWO_HOSTS))).await;
        let session = connect_plain(&f, RejoinTimes::default()).await;
        let got = offered(&session, 1).await;
        assert_eq!(got[0], [FIRST, SECOND, STUN], "every server, untouched");
        assert_eq!(session.attempts_for_test()[0].host, None);
        session.close().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_signal_session_offers_one_turn_host_per_attempt() {
        let (f, _pool) = offering_with(Some(turn_services(&TWO_HOSTS))).await;
        let (session, _r) = connect(&f, None, RejoinTimes::default()).await;
        let got = offered(&session, 1).await;
        assert_eq!(got[0], [FIRST, STUN], "one TURN host and the STUN server");
        assert_eq!(
            session.attempts_for_test()[0].host.as_deref(),
            Some("127.0.0.1")
        );
        // Nothing blamed: a rejoin offers the same host again.
        answered(&f, 0).await;
        session.reconnect("test");
        let got = offered(&session, 2).await;
        assert_eq!(got[1], [FIRST, STUN]);
        // A host blamed is left out of the next attempt: the attempt ends
        // (its peer connection is closed, as a stalled relay pair's is) and
        // the setup that follows offers the other.
        answered(&f, 1).await;
        session.ice_failed_for_test(1);
        end_attempt(&session);
        let got = offered(&session, 3).await;
        assert_eq!(got[2], [SECOND, STUN]);
        assert_eq!(session.skipped_for_test(), ["127.0.0.1"]);
        session.close().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ice_that_never_connected_blames_the_host() {
        let log = Capture::start(false);
        let (f, _pool) = offering_with(Some(turn_services(&TWO_HOSTS))).await;
        let (session, _r) = connect(&f, None, RejoinTimes::default()).await;
        offered(&session, 1).await;
        assert!(!session.attempts_for_test()[0].connected());
        session.ice_failed_for_test(0);
        // Said once for the attempt, with Go's words.
        session.ice_failed_for_test(0);
        let said = lines_with(&log.lines(), "ICE never connected");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].ends_with(
                "jitsi: ICE never connected - another TURN host next attempt (1 of 2 left out)"
            ),
            "{said:?}"
        );
        assert_eq!(session.skipped_for_test(), ["127.0.0.1"]);
        // The next attempt offers the other host; when that fails too, the
        // set starts over.
        answered(&f, 0).await;
        end_attempt(&session);
        let got = offered(&session, 2).await;
        assert_eq!(got[1], [SECOND, STUN]);
        answered(&f, 1).await;
        session.ice_failed_for_test(1);
        let said = lines_with(&log.lines(), "ICE never connected");
        assert!(
            said[1].ends_with("jitsi: ICE never connected - every TURN host failed, starting over"),
            "{said:?}"
        );
        end_attempt(&session);
        let got = offered(&session, 3).await;
        assert_eq!(got[2], [FIRST, STUN]);
        assert!(session.skipped_for_test().is_empty());
        session.close().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ice_that_connected_over_any_pair_blames_nothing() {
        let log = Capture::start(false);
        let (f, pool) = offering_with(Some(turn_services(&TWO_HOSTS))).await;
        let (session, _r) = connect(&f, None, RejoinTimes::default()).await;
        let accept = accept_of(&f, 0).await;
        let _side = serve_bridge(take_jvb(&pool, 0), &accept).await;
        until("the bridge to open", || session.can_send()).await;
        let att = session.attempts_for_test()[0].clone();
        until("ICE to connect", || att.connected()).await;
        // Whatever the state does later, the attempt blames nothing.
        session.ice_failed_for_test(0);
        assert!(session.skipped_for_test().is_empty());
        assert!(
            lines_with(&log.lines(), "ICE never connected").is_empty(),
            "{:?}",
            log.lines()
        );
        session.close().await;
    }

    /// The channel's opening is not the bridge's answer: what the watch on a
    /// relay pair waits for is the hello.
    #[tokio::test(flavor = "current_thread")]
    async fn an_attempt_is_answered_by_the_bridge_s_hello_and_not_by_the_channel() {
        let (f, pool) = offering().await;
        let (session, _r) = connect(&f, None, RejoinTimes::default()).await;
        let accept = accept_of(&f, 0).await;
        let side = serve_silent_bridge(take_jvb(&pool, 0), &accept).await;
        until("the client's hello", || side.greeted()).await;
        let att = session.attempts_for_test()[0].clone();
        assert!(att.bridge_open());
        assert!(!att.bridge_answered());
        assert!(!session.can_send());
        side.say_hello();
        until("the bridge to open", || session.can_send()).await;
        assert!(att.bridge_answered());
        session.close().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_pair_line_is_written_once_per_attempt_and_names_no_address() {
        let log = Capture::start(false);
        let (f, pool) = offering().await;
        let (session, _r) = connect(&f, None, RejoinTimes::default()).await;
        let accept = accept_of(&f, 0).await;
        let _side = serve_bridge(take_jvb(&pool, 0), &accept).await;
        until("the bridge to open", || session.can_send()).await;
        until("the pair line", || {
            !lines_with(&log.lines(), DIRECT_PAIR_LOG).is_empty()
        })
        .await;
        // Further ICE events of the attempt write nothing more.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(lines_with(&log.lines(), DIRECT_PAIR_LOG).len(), 1);
        // A new attempt writes its own.
        session.reconnect("test");
        let accept = accept_of(&f, 1).await;
        let _side2 = serve_bridge(take_jvb(&pool, 1), &accept).await;
        until("the second pair line", || {
            lines_with(&log.lines(), DIRECT_PAIR_LOG).len() >= 2
        })
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let pair = lines_with(&log.lines(), "ICE connected over");
        assert_eq!(pair.len(), 2, "{pair:?}");
        for l in &pair {
            assert!(
                l.ends_with("jitsi: ICE connected over a direct pair"),
                "the line is the words and nothing after them: {l}"
            );
            assert!(!l.contains("127.0.0.1"), "{l}");
        }
        session.close().await;
    }

    /// What no line and no error of a Talk session may hold.
    const SECRETS: [&str; 7] = [
        "acme",
        "abcdefghijkl",
        "ABCDEFGHIJKL",
        "0123456789abcdef",
        "tok-",
        "sessionToken",
        "ktalk",
    ];

    fn assert_none(what: &str, text: &str) {
        for secret in SECRETS {
            assert!(!text.contains(secret), "{what} names {secret:?}: {text}");
        }
    }

    use crate::session::PRESENCE_EVERY;

    /// One whole signal session against the fake: the join, a rejoin the
    /// fake refuses once (403 on the upgrade), a gap, a presence leave, a
    /// stalled relay host, a close. Nothing it logs or returns names the
    /// space, the room, the conference or the token; the lines Go writes
    /// with `the room` hold it.
    #[tokio::test(flavor = "current_thread")]
    async fn a_talk_session_logs_and_returns_nothing_of_the_room() {
        const SERVER_ID: &str = "b0b0b0b0";
        let log = Capture::start(true);
        let pool: Pool = Arc::default();
        let mut opts = offering_opts(&pool, Some(turn_services(&["127.0.0.1"])));
        opts.refuse_range = Some((1, 2));
        // The refusal quotes the room of the rejoin's credentials (the first
        // refresh issues number 2), as a server that names it would.
        opts.refuse_reason = Some(format!(
            "Forbidden for {HOST} {} {}",
            conference(2),
            token(2)
        ));
        let f = fake(opts).await;
        let issuer = Issuer::new();
        PRESENCE_EVERY.with(|c| c.set(Some(Duration::from_millis(10))));
        let (session, _r) =
            connect_with(&f, Some(issuer.refresh()), RejoinTimes::default(), true).await;
        PRESENCE_EVERY.with(|c| c.set(None));
        let room = Arc::new(Mutex::new(vec![
            "srv00001".to_owned(),
            "cli00002".to_owned(),
        ]));
        let r2 = room.clone();
        session.set_occupants_for_test(move || r2.lock().unwrap().clone());

        // The first bridge, the server confirmed.
        let accept = accept_of(&f, 0).await;
        let side0 = serve_bridge(take_jvb(&pool, 0), &accept).await;
        until("the bridge to open", || session.can_send()).await;
        session.confirm_peer(SERVER_ID).unwrap();
        let local = session.bridge().local_epoch();

        // A gap: the rejoin's upgrade is refused (403), the full reconnect's
        // is not.
        say_numbered(&side0, local, 1, b"a");
        say_numbered(&side0, local, 3, b"b");
        until("the full reconnect's join", || upgrades(&f) >= 3).await;
        let accept = accept_of(&f, 1).await;
        let side1 = serve_bridge(take_jvb(&pool, 1), &accept).await;
        until("the second bridge", || {
            session.can_send() && session.last_peer_for_test().is_some_and(|p| !p.is_ended())
        })
        .await;
        assert!(issuer.calls() >= 2, "credentials issued before each join");

        // The server leaves the room after it was seen.
        session.confirm_peer(SERVER_ID).unwrap();
        say_numbered(&side1, session.bridge().local_epoch(), 1, b"c");
        until("the server latched", || {
            session.bridge().latched().is_some()
        })
        .await;
        until("the server seen", || session.peer_seen()).await;
        // Let the watch name it before it goes.
        tokio::time::sleep(Duration::from_millis(100)).await;
        room.lock().unwrap().retain(|n| n != "srv00001");
        until("the leave", || {
            !lines_with(&log.lines(), "the peer left the room").is_empty()
        })
        .await;
        until("the rejoin's attempt", || {
            session.attempts_for_test().len() >= 3
        })
        .await;

        // A relay pair that carried no SCTP, for the attempt now running.
        session.relay_stalled_for_test(2);
        session.close().await;

        let lines = log.lines();
        let text = lines.join("\n");
        assert_none("the log", &text);
        for want in [
            "jitsi: rejoin the room (non-blocking) ...",
            "jitsi: rejoin failed:",
            "unexpected status: HTTP/1.1 403 Forbidden for <space> <conference> <token>",
            "jitsi: full reconnect the room ...",
            "jitsi reconnect requested: the peer left the room",
            "jitsi: the relay pair carried no SCTP for 5s - the only TURN host is tried again",
            "jitsi: session-initiate received; colibri-ws=",
            crate::seq::CLIENT_GAP_LINE,
        ] {
            assert!(
                lines.iter().any(|l| l.contains(want)),
                "no line holds {want:?}:\n{text}"
            );
        }
    }

    /// The errors a join and a rejoin return hold none of it, and keep their
    /// words.
    #[tokio::test(flavor = "current_thread")]
    async fn join_and_rejoin_errors_withhold_the_room() {
        let _log = Capture::start(true);
        // The first upgrade is refused: the join's error.
        let quoted = format!("Forbidden for {HOST} {} {TOKEN0}", conference(0));
        let f = fake(Opts {
            refuse_ws: true,
            refuse_reason: Some(quoted),
            ..Opts::default()
        })
        .await;
        let e = Session::connect(SessionConfig {
            join: join_config(&f),
            host_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            relay_only: false,
            require_targeted_peer: false,
            on_data: Arc::new(|_| {}),
            on_data_async: None,
            on_ended: Arc::new(|_| {}),
            on_reconnected: Arc::new(|| {}),
            times: quick_times(),
            timing: default_timing(),
            frame: FrameMode::Sequenced,
            refresh: None,
        })
        .await
        .expect_err("the upgrade was refused");
        assert!(e.0.starts_with("jitsi join muc: xmpp dial: "), "{}", e.0);
        assert_none("the join's error", &e.0);
        assert!(
            e.0.ends_with("Forbidden for <space> <conference> <token>"),
            "the server's quote is cut: {}",
            e.0
        );

        // A rejoin whose joins are all refused.
        let f = fake(Opts {
            refuse_range: Some((1, usize::MAX)),
            refuse_reason: Some(format!("Forbidden for {HOST} {} {TOKEN0}", conference(0))),
            ..Opts::default()
        })
        .await;
        let (session, _r) = connect(&f, None, quick_times()).await;
        let r = crate::session::rejoin(session.sh_for_test()).await;
        let e = r.expect_err("every join was refused");
        assert!(matches!(e, crate::session::RejoinError::Failed(_)), "{e:?}");
        assert_none("the rejoin's error", &e.to_string());
        assert!(
            e.to_string().contains("<conference>"),
            "the server's quote is cut: {e}"
        );
        session.close().await;
    }
}
