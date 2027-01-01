// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The session's tests, against `FakeDion` (`dion_test.go`). Waits are
//! shortened through [`Waits`]; no test asserts an upper bound on a time,
//! and the lower bounds are a half of the wait they stand for. A test that
//! counts the asks of the client holds the retry period at a second or
//! more ([`slow_retry`]), so that an answer a loaded machine processes late
//! does not make the loop ask once more under the count.

use std::net::Ipv4Addr;
use std::sync::atomic::AtomicUsize;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use olc_interop::load_engine;
use olc_vp8channel::wire::epoch_header;
use serde_json::{json, Value};

use super::*;
use crate::auth::tests::SLUG;
use crate::testing::{bounded, FakeDion, Rec, Speakers};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Go's `fast`: every wait of the client shortened.
pub(crate) fn fast() -> Waits {
    Waits {
        speakers_after_ice: Duration::from_millis(20),
        stat_first: Duration::from_millis(40),
        stat_every: Duration::from_millis(80),
        screen_retry: Duration::from_millis(100),
        stall_after: Duration::from_millis(300),
        stale_expiry: Duration::from_millis(1500),
        ..Waits::default()
    }
}

/// [`fast`] with the screen-share retry at `secs` seconds: a count of asks
/// holds while an answer is processed within that period. The stall rule
/// is set far out too: a confirmed sharer whose video never comes (the
/// fake sends none here) would be marked stale at `stall_after` and asked
/// for again when the mark expires, which is a count of its own.
pub(crate) fn slow_retry(secs: u64) -> Waits {
    Waits {
        screen_retry: Duration::from_secs(secs),
        stall_after: Duration::from_secs(60),
        stale_expiry: Duration::from_secs(120),
        ..fast()
    }
}

pub(crate) fn settings(fake: &FakeDion, waits: Waits) -> Settings {
    Settings {
        credentials: fake.credentials(),
        host_ip: Some(LOOPBACK),
        refresh: Some(fake.refresh()),
        max_joins: 0,
        waits,
    }
}

/// A session joined to `fake`.
pub(crate) async fn up(
    fake: &FakeDion,
    waits: Waits,
) -> (Arc<Session>, mpsc::Receiver<EngineEvent>) {
    let (session, events) = Session::new(settings(fake, waits)).unwrap();
    session.add_video_track();
    bounded(session.connect()).await.unwrap();
    (session, events)
}

/// Polls `cond` until it holds, or fails the test after 20 s.
pub(crate) async fn within(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not within 20 s: {what}");
}

/// What the call answers a speakers state request with: `sharer` shares
/// its screen (user `u-<id>` less its `s-`), and two camera guests.
pub(crate) fn speakers_of(sharer: &str) -> Speakers {
    let sharer = sharer.to_owned();
    Arc::new(move |_me: &str| {
        let user = format!("u-{}", sharer.trim_start_matches("s-"));
        json!({
            "speakers": [
                {"session_id": sharer, "user_id": user, "name": "srv", "cam_state": false, "is_guest": true},
                {"session_id": "s-phone", "user_id": "u-phone", "name": "ph", "cam_state": true, "is_guest": true},
                {"session_id": "s-phone2", "user_id": "u-phone2", "name": "p2", "cam_state": true, "is_guest": true},
            ],
            "screensharing": {"session_id": sharer, "user_id": user, "name": "srv"},
        })
    })
}

/// The `(session_id, transceiver_id, user_id)` of a screen share request.
pub(crate) fn screen_request(r: &Rec) -> (String, String, String) {
    let field = |k: &str| r.params[k].as_str().unwrap_or("").to_owned();
    (
        field("session_id"),
        field("transceiver_id"),
        field("user_id"),
    )
}

/// A frame of the transport's: the epoch header and `n` bytes.
pub(crate) fn frame(tag: u8, n: usize) -> Vec<u8> {
    let mut frame = epoch_header(1, 2, 3).to_vec();
    frame.extend((0..n).map(|i| tag ^ (i as u8)));
    frame
}

pub(crate) fn gaps(recs: &[Rec]) -> Vec<Duration> {
    recs.windows(2)
        .map(|w| w[1].at.duration_since(w[0].at))
        .collect()
}

/// A generation of `session`'s on a socket of its own, with nothing joined
/// over it: the loss of a join and its peer's news, told by hand.
async fn a_generation(session: &Arc<Session>) -> Arc<Generation> {
    let (token, api) = {
        let held = locked(&session.creds);
        (held.token.clone(), held.api.clone())
    };
    let id = uuid::Uuid::new_v4().hyphenated().to_string();
    let url = signal::connect_wss(&Default::default(), &api, &token, &id)
        .await
        .unwrap();
    let (socket, _events) = Signal::dial(&url, &session.waits).await.unwrap();
    Generation::new(Arc::downgrade(session), socket, id, session.waits).0
}

/// The call ends a join in the moment its media comes up: the loss was
/// told first, to a join that had not connected, so the join has to hear
/// it. A join that went on would be one nobody rejoins: a loss is told
/// once.
#[tokio::test]
async fn a_join_lost_as_its_media_comes_up_fails() {
    let fake = FakeDion::start().await;
    let (session, _events) = Session::new(settings(&fake, fast())).unwrap();
    let gen = bounded(a_generation(&session)).await;
    gen.lose("the call was ended (you_kicked)");
    gen.moved(PcState::Connected);
    // More than once: of two things that are ready, a wait picks either.
    for _ in 0..64 {
        assert_eq!(
            bounded(gen.await_connected()).await,
            Err(Error::ConnectFailed)
        );
    }
    assert!(!gen.connected_now());
    assert_eq!(session.rejoins_asked(), 0);
}

/// The other order, from the first moment at which anyone can know that the
/// media is up: the loss is a rejoin's.
#[tokio::test]
async fn a_loss_right_after_the_media_came_up_asks_for_a_rejoin() {
    let fake = FakeDion::start().await;
    let (session, _events) = Session::new(settings(&fake, fast())).unwrap();
    for asked in 1..=64 {
        let gen = bounded(a_generation(&session)).await;
        let kicker = std::thread::spawn({
            let gen = gen.clone();
            move || {
                while *gen.pc.borrow() != PcState::Connected {
                    std::hint::spin_loop();
                }
                gen.lose("the call was ended (you_kicked)");
            }
        });
        gen.moved(PcState::Connected);
        kicker.join().unwrap();
        assert_eq!(session.rejoins_asked(), asked);
        assert_eq!(bounded(gen.await_connected()).await, Ok(()));
    }
}

#[tokio::test]
async fn a_session_without_an_event_id_is_refused() {
    let fake = FakeDion::start().await;
    let mut s = settings(&fake, fast());
    s.credentials.event_id = Zeroizing::new(String::new());
    let err = Session::new(s).unwrap_err();
    assert_eq!(err, Error::NoEventId);
    assert_eq!(err.to_string(), "dion: no event_id in the credentials");
    assert_eq!(fake.wss_count(), 0);
}

#[tokio::test]
async fn a_session_with_no_track_or_closed_does_not_connect() {
    let fake = FakeDion::start().await;
    let (session, _events) = Session::new(settings(&fake, fast())).unwrap();
    assert_eq!(bounded(session.connect()).await, Err(Error::NoVideoTrack));
    session.add_video_track();
    session.shutdown().await;
    assert_eq!(bounded(session.connect()).await, Err(Error::SessionClosed));
    assert_eq!(fake.wss_count(), 0);
}

#[tokio::test]
async fn a_join_that_never_gets_you_joined_fails() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.silent_join = true);
    let waits = Waits {
        join: Duration::from_millis(200),
        ..fast()
    };
    let (session, _events) = Session::new(settings(&fake, waits)).unwrap();
    session.add_video_track();
    let started = Instant::now();
    assert_eq!(bounded(session.connect()).await, Err(Error::NoYouJoined));
    assert!(started.elapsed() >= Duration::from_millis(200));
    // The join's generation went with it.
    assert_eq!(session.session_id(), "");
    assert!(!session.can_send());
}

#[tokio::test]
async fn a_refused_connect_wss_is_an_error_and_makes_no_generation() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.wss_status = 403);
    let (session, _events) = Session::new(settings(&fake, fast())).unwrap();
    session.add_video_track();
    let err = bounded(session.connect()).await.unwrap_err();
    assert!(matches!(err, Error::WssRefused(_)), "{err}");
    assert!(err.to_string().contains("403"), "{err}");
    assert_eq!(session.session_id(), "");
}

#[tokio::test]
async fn a_dropped_connect_takes_its_generation_down() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.silent_join = true);
    let (session, _events) = Session::new(settings(&fake, fast())).unwrap();
    session.add_video_track();
    let gave_up = tokio::time::timeout(Duration::from_millis(300), session.connect()).await;
    assert!(gave_up.is_err(), "the join should still be waiting");
    assert_eq!(session.session_id(), "");
}

#[test]
fn candidates_are_held_then_trickled_one_by_one() {
    let c = |n: u32| Candidate {
        candidate: format!("candidate:{n}"),
        sdp_mid: "0".to_owned(),
        sdp_mline_index: 0,
        username_fragment: None,
    };
    let mut held = Candidates::default();
    assert_eq!(held.add(c(1)), None);
    assert_eq!(held.add(c(2)), None);
    // The first batch carries every held candidate, in order.
    assert_eq!(held.open(), vec![c(1), c(2)]);
    // Each later one is a batch of its own.
    assert_eq!(held.add(c(3)), Some(vec![c(3)]));
    assert_eq!(held.add(c(4)), Some(vec![c(4)]));
    assert_eq!(held.open(), Vec::<Candidate>::new());
}

#[test]
fn held_candidates_are_bounded() {
    let mut held = Candidates::default();
    for n in 0..MAX_HELD_CANDIDATES + 5 {
        held.add(Candidate {
            candidate: format!("candidate:{n}"),
            sdp_mid: "0".to_owned(),
            sdp_mline_index: 0,
            username_fragment: None,
        });
    }
    held.add(Candidate {
        candidate: "x".repeat(MAX_CANDIDATE + 1),
        sdp_mid: "0".to_owned(),
        sdp_mline_index: 0,
        username_fragment: None,
    });
    assert_eq!(held.open().len(), MAX_HELD_CANDIDATES);
}

#[tokio::test]
async fn candidates_wait_for_the_answer() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.answer_delay = Duration::from_millis(300));
    let (_session, _events) = up(&fake, fast()).await;
    let answered = fake.read(|s| s.answered_at[0]);
    let batches = fake.all(frames::CANDIDATES);
    assert!(!batches.is_empty());
    for batch in &batches {
        assert!(batch.at >= answered, "a candidate went before the answer");
    }
    // The first batch carries the host candidate, as the web client writes
    // one.
    let first = batches[0].unzipped();
    let list = first["candidates"].as_array().unwrap();
    assert!(!list.is_empty());
    let one: Value =
        serde_json::from_slice(&STANDARD.decode(list[0].as_str().unwrap()).unwrap()).unwrap();
    assert!(one["candidate"].as_str().unwrap().starts_with("candidate:"));
    assert_eq!(one["sdpMid"], "0");
    assert_eq!(one["sdpMLineIndex"], 0);
    assert!(one["usernameFragment"]
        .as_str()
        .is_some_and(|u| !u.is_empty()));
}

#[tokio::test]
async fn client_asks_speakers_state_after_ice() {
    let fake = FakeDion::start().await;
    let waits = Waits {
        speakers_after_ice: Duration::from_millis(300),
        ..fast()
    };
    let (_session, _events) = up(&fake, waits).await;
    within("cam_state_change", || fake.count(frames::CAM_STATE) == 1).await;
    assert_eq!(
        fake.all(frames::CAM_STATE)[0].params,
        json!({"state": true})
    );
    within("speakers state", || {
        fake.count(frames::SPEAKERS_STATE_REQUEST) >= 1
    })
    .await;
    let cam = fake.all(frames::CAM_STATE)[0].at;
    let first = &fake.all(frames::SPEAKERS_STATE_REQUEST)[0];
    // A half of the wait: no earlier than the media had time to come up.
    assert!(
        first.at.duration_since(cam) >= Duration::from_millis(150),
        "asked {:?} after ICE",
        first.at.duration_since(cam)
    );
    assert_eq!(
        first.unzipped(),
        json!({
            "session_ids": [],
            "tile_params": {"mode": "mosaic", "mosaic_params": {"max_tiles_count": 9}, "is_mode_blocked": false},
            "input_video_quality": "auto",
            "screen_params": {"height": 720, "width": 1280},
        })
    );
}

#[tokio::test]
async fn client_subscribes_to_the_screen_share_only() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.speakers = Some(speakers_of("s-srv")));
    let (_session, _events) = up(&fake, slow_retry(5)).await;
    within("the screen share subscription", || {
        fake.count(frames::GET_SCREEN) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(fake.count(frames::GET_SCREEN), 1);
    assert_eq!(
        screen_request(&fake.all(frames::GET_SCREEN)[0]),
        ("s-srv".to_owned(), "14".to_owned(), "u-srv".to_owned())
    );
    assert_eq!(
        fake.count(frames::GET_VIDEO),
        0,
        "the client pulled a camera"
    );
    assert_eq!(fake.count(frames::SCREEN_ON), 0);
    assert_eq!(fake.count(frames::CAM_STATE), 1);
    // The camera went out on mid 12.
    within("the camera's stream", || fake.camera_ssrc().is_some()).await;
}

#[tokio::test]
async fn client_retries_screen_share_until_on() {
    let fake = FakeDion::start().await;
    let waits = slow_retry(1);
    fake.set(|s| {
        s.speakers = Some(speakers_of("s-srv"));
        s.screen_codes = vec![105, 105, 0];
    });
    let (_session, _events) = up(&fake, waits).await;
    within("three requests", || fake.count(frames::GET_SCREEN) >= 3).await;
    let asks = fake.all(frames::GET_SCREEN);
    for gap in gaps(&asks[..3]) {
        assert!(gap >= waits.screen_retry / 2, "retried after {gap:?}");
    }
    tokio::time::sleep(3 * waits.screen_retry).await;
    assert_eq!(
        fake.count(frames::GET_SCREEN),
        3,
        "asked after the share was on"
    );
}

/// A 105 asks the speakers state again at once, not on the next period:
/// with a retry period no test waits out, the second request for the
/// speakers can only be the answer to the 105 (the loop's own asks come a
/// period apart).
#[tokio::test]
async fn a_105_asks_the_speakers_state_again_at_once() {
    let fake = FakeDion::start().await;
    fake.set(|s| {
        s.speakers = Some(speakers_of("s-srv"));
        s.screen_codes = vec![105, 0];
    });
    let (_session, _events) = up(&fake, slow_retry(30)).await;
    within("the first ask", || fake.count(frames::GET_SCREEN) >= 1).await;
    // The first request for the speakers made the ask; the second can only
    // be the answer to the 105.
    within("the speakers state asked again after the 105", || {
        fake.count(frames::SPEAKERS_STATE_REQUEST) >= 2
    })
    .await;
    assert_eq!(
        fake.count(frames::GET_SCREEN),
        1,
        "the period of 30 s was not waited out"
    );
}

#[tokio::test]
async fn client_keeps_asking_whatever_the_answer() {
    let fake = FakeDion::start().await;
    let waits = slow_retry(1);
    fake.set(|s| {
        s.speakers = Some(speakers_of("s-srv"));
        // No answer, a refusal, then the share.
        s.screen_codes = vec![-1, 500, 0];
    });
    let (_session, _events) = up(&fake, waits).await;
    within("three requests", || fake.count(frames::GET_SCREEN) >= 3).await;
    for gap in gaps(&fake.all(frames::GET_SCREEN)[..3]) {
        assert!(gap >= waits.screen_retry / 2, "asked again after {gap:?}");
    }
    tokio::time::sleep(3 * waits.screen_retry).await;
    assert_eq!(
        fake.count(frames::GET_SCREEN),
        3,
        "asked after the share was on"
    );
}

#[tokio::test]
async fn client_retry_stops_when_the_sharer_leaves() {
    let fake = FakeDion::start().await;
    let waits = fast();
    fake.set(|s| {
        s.speakers = Some(speakers_of("s-srv"));
        s.screen_codes = vec![105];
    });
    let (_session, _events) = up(&fake, waits).await;
    within("two requests", || fake.count(frames::GET_SCREEN) >= 2).await;
    fake.set(|s| s.speakers = Some(Arc::new(|_: &str| json!({"speakers": []}))));
    fake.send(frames::SPEAKER_DISCONNECTED, json!({"session_id": "s-srv"}))
        .await;
    tokio::time::sleep(2 * waits.screen_retry).await;
    let n = fake.count(frames::GET_SCREEN);
    tokio::time::sleep(6 * waits.screen_retry).await;
    assert_eq!(
        fake.count(frames::GET_SCREEN),
        n,
        "still retrying for a session that left"
    );
}

#[tokio::test]
async fn client_follows_a_restarted_server() {
    let fake = FakeDion::start().await;
    let sharer = Arc::new(Mutex::new("s-server".to_owned()));
    let named = sharer.clone();
    fake.set(|s| {
        s.speakers = Some(Arc::new(move |_: &str| {
            let id = named.lock().unwrap().clone();
            let user = format!("u-{id}");
            json!({
                "speakers": [{"session_id": id, "user_id": user, "name": "srv"}],
                "screensharing": {"session_id": id, "user_id": user},
            })
        }));
    });
    let (_session, _events) = up(&fake, slow_retry(5)).await;
    within("the first subscription", || {
        fake.count(frames::GET_SCREEN) >= 1
    })
    .await;
    assert_eq!(
        screen_request(&fake.all(frames::GET_SCREEN)[0]).0,
        "s-server"
    );
    *sharer.lock().unwrap() = "s-server-2".to_owned();
    fake.send(
        frames::SPEAKER_DISCONNECTED,
        json!({"session_id": "s-server"}),
    )
    .await;
    fake.joined("s-server-2", false).await;
    within("the new server subscribed", || {
        fake.all(frames::GET_SCREEN)
            .iter()
            .any(|r| screen_request(r).0 == "s-server-2")
    })
    .await;
    let asks = fake.all(frames::GET_SCREEN);
    let (session, mid, _) = screen_request(asks.last().unwrap());
    assert_eq!((session.as_str(), mid.as_str()), ("s-server-2", "14"));
}

#[tokio::test]
async fn client_ignores_other_cameras() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.speakers = Some(speakers_of("s-srv")));
    let (_session, _events) = up(&fake, fast()).await;
    within("the subscription", || fake.count(frames::GET_SCREEN) >= 1).await;
    let before = fake.count(frames::SPEAKERS_STATE_REQUEST);
    fake.joined("s-phone2", true).await;
    within("speakers state asked on a join", || {
        fake.count(frames::SPEAKERS_STATE_REQUEST) > before
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Every ask names the sharer, whatever the number of them.
    assert!(fake
        .all(frames::GET_SCREEN)
        .iter()
        .all(|r| screen_request(r).0 == "s-srv"));
    assert_eq!(fake.count(frames::GET_VIDEO), 0);
}

#[tokio::test]
async fn client_ignores_its_own_past_sessions() {
    let fake = FakeDion::start().await;
    // The call keeps naming a session this client used before a rejoin.
    fake.set(|s| s.speakers = Some(speakers_of("s-old")));
    let (session, _events) = Session::new(settings(&fake, fast())).unwrap();
    session.add_video_track();
    session.remember("s-old");
    bounded(session.connect()).await.unwrap();
    fake.joined("s-x", false).await;
    within("speakers state", || {
        fake.count(frames::SPEAKERS_STATE_REQUEST) >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fake.count(frames::GET_SCREEN),
        0,
        "the client subscribed to its own session"
    );
}

#[tokio::test]
async fn past_sessions_are_kept_to_the_last_sixty_four() {
    let fake = FakeDion::start().await;
    let (session, _events) = Session::new(settings(&fake, fast())).unwrap();
    for n in 0..PAST_KEPT + 10 {
        session.remember(&format!("s-{n}"));
    }
    // A session id said twice is kept once.
    session.remember("s-70");
    assert!(!session.was_mine("s-0"));
    assert!(!session.was_mine("s-9"));
    assert!(session.was_mine("s-10"));
    assert!(session.was_mine(&format!("s-{}", PAST_KEPT + 9)));
    assert_eq!(locked(&session.past).len(), PAST_KEPT);
}

#[tokio::test]
async fn stats_cadence() {
    let fake = FakeDion::start().await;
    let waits = fast();
    let (session, _events) = up(&fake, waits).await;
    within("pc_ice_stat", || fake.count(frames::PC_ICE_STAT) == 1).await;
    assert_eq!(
        fake.all(frames::PC_ICE_STAT)[0].params,
        json!({"device": "web"})
    );
    within("client stats at each tick", || {
        fake.count(frames::CLIENT_STAT) >= 4
    })
    .await;
    assert!(
        fake.index(frames::PC_ICE_STAT) < fake.index(frames::CLIENT_STAT),
        "client_stat before pc_ice_stat"
    );
    assert_eq!(fake.count(frames::PC_ICE_STAT), 1);
    // After the first, a report every `stat_every`.
    let stats = fake.all(frames::CLIENT_STAT);
    for gap in gaps(&stats[1..4]) {
        assert!(gap >= waits.stat_every / 2, "a report after {gap:?}");
    }
    session.shutdown().await;
    tokio::time::sleep(waits.stat_every).await;
    let n = session.stats_sent();
    tokio::time::sleep(4 * waits.stat_every).await;
    assert_eq!(
        session.stats_sent(),
        n,
        "stats still counted after the close"
    );
}

/// What a JSON value is made of, its leaves reduced to their kinds.
fn shape(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), shape(v))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(shape).collect()),
        Value::Number(_) => json!("number"),
        Value::String(_) => json!("string"),
        Value::Bool(_) => json!("bool"),
        Value::Null => Value::Null,
    }
}

#[tokio::test]
async fn stats_name_the_clients_send_mid() {
    // The share never comes on: the report names no video in.
    let fake = FakeDion::start().await;
    fake.set(|s| {
        s.speakers = Some(speakers_of("s-srv"));
        s.screen_codes = vec![105];
    });
    let (_session, _events) = up(&fake, fast()).await;
    within("client stats", || fake.count(frames::CLIENT_STAT) >= 3).await;
    for rec in fake.all(frames::CLIENT_STAT) {
        let report = rec.unzipped();
        assert_eq!(report["video"]["in"], json!([]));
        let out = &report["video"]["out_v2"];
        assert_eq!(out.as_array().unwrap().len(), 1);
        assert_eq!(out[0]["mid"], 12);
        assert_eq!(out[0]["codec"], "VP8");
        assert_eq!(out[0]["framerate"], 25);
        assert_eq!(out[0]["scalability_mode"], "L1T1");
        assert_eq!(out[0]["resolution"], json!({"height": 720, "width": 1280}));
        assert_eq!(report["video"]["out"], out[0]);
        assert_eq!(report["audio"]["in"]["mid"], 9);
        assert_eq!(report["audio"]["in"]["codec"], "opus");
    }

    // The share is on: video in mid 14, in the shape of Go's report.
    let fake = FakeDion::start().await;
    fake.set(|s| s.speakers = Some(speakers_of("s-srv")));
    let (_session, _events) = up(&fake, fast()).await;
    within("a report with the share in", || {
        fake.all(frames::CLIENT_STAT).iter().any(|r| {
            r.unzipped()["video"]["in"]
                .as_array()
                .is_some_and(|a| a.len() == 1)
        })
    })
    .await;
    let ours = fake
        .all(frames::CLIENT_STAT)
        .into_iter()
        .map(|r| r.unzipped())
        .find(|r| r["video"]["in"].as_array().is_some_and(|a| a.len() == 1))
        .unwrap();
    assert_eq!(ours["video"]["in"][0]["mid"], 14);
    assert_eq!(ours["video"]["in"][0]["session_id"], "s-srv");
    let file = load_engine("dion/frames_client.json");
    let go = file["frames"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "client_stat")
        .unwrap();
    assert_eq!(shape(&ours), shape(&go["frame"]["params"]["zip"]));
}

#[tokio::test]
async fn a_join_publishes_the_camera_and_hears_the_sharer() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.speakers = Some(speakers_of("s-srv")));
    let (session, _events) = up(&fake, fast()).await;
    let heard: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let sink = heard.clone();
    session.set_frame_handler(Some(Arc::new(move |f: &[u8]| {
        sink.lock().unwrap().push(f.to_vec());
    })));
    let keyframes = Arc::new(AtomicUsize::new(0));
    let asked = keyframes.clone();
    session.set_keyframe_handler(Some(Arc::new(move || {
        asked.fetch_add(1, Ordering::AcqRel);
    })));
    assert_eq!(session.carrier(), Carrier::Vp8);
    within("the session can send", || session.can_send()).await;
    assert!(session.subscriber_can_send());

    // The camera: what is written reaches the call as VP8, payload type 96.
    within("a packet of the camera at the call", || {
        assert!(session.write_sample(b"abc"));
        fake.read(|s| s.got.iter().any(|g| g.pt == VIDEO_TYPE))
    })
    .await;
    let got = fake.read(|s| s.got[0].clone());
    assert_eq!(got.pt, 96);
    assert!(got.marker);
    assert_eq!(
        got.payload.first(),
        Some(&0x10),
        "S bit of a VP8 descriptor"
    );
    assert!(got.payload.ends_with(b"abc"), "{:?}", got.payload);
    assert_eq!(
        Some(got.ssrc),
        fake.camera_ssrc(),
        "not the camera's stream"
    );

    // The sharer's frame reaches the handler byte for byte.
    let shared = frame(0x11, 2600);
    for _ in 0..1500 {
        fake.send_on_screen(&shared);
        if !heard.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(heard.lock().unwrap().first(), Some(&shared));

    // A camera slot's does not.
    let other = frame(0x22, 2600);
    for _ in 0..20 {
        fake.send_on_slot(3, &other);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        heard.lock().unwrap().iter().all(|f| *f != other),
        "a slot's video reached the handler"
    );

    // The call asks for a keyframe of the camera.
    within("a keyframe request", || {
        fake.pli_camera();
        keyframes.load(Ordering::Acquire) > 0
    })
    .await;
    assert_eq!(session.rejoins_asked(), 0);
}

const VIDEO_TYPE: u8 = 96;

#[tokio::test]
async fn closing_leaves_the_call_with_a_close_frame_only() {
    let fake = FakeDion::start().await;
    let (session, _events) = up(&fake, fast()).await;
    assert_eq!(session.session_id(), fake.session());
    session.shutdown().await;
    within("the close frame", || fake.read(|s| s.close_codes == [1000])).await;
    assert!(!session.can_send());
    assert_eq!(fake.count(frames::SCREEN_OFF), 0);
    // A closed session takes a sample and drops it.
    assert!(session.write_sample(b"abc"));
}

#[test]
fn turn_servers_are_the_calls_own() {
    let server = |urls: &[&str], user: &str, pass: &str| IceServer {
        urls: urls.iter().map(|u| (*u).to_owned()).collect(),
        username: user.to_owned(),
        credential: Zeroizing::new(pass.to_owned()),
    };
    let servers = [
        server(&["stun:stun.example:3478"], "", ""),
        server(
            &[
                "turn:91.231.135.155:19302",
                "turn:t.example?transport=tcp",
                "turn:91.231.135.155:19302",
                "stun:s.example",
                "nonsense",
            ],
            "u",
            "c",
        ),
    ];
    let got: Vec<(String, u16, String, String)> = turn_servers(&servers)
        .iter()
        .map(|t| {
            (
                t.host.clone(),
                t.port,
                format!("{:?}", t.transport),
                format!("{}:{}", &*t.username, &*t.password),
            )
        })
        .collect();
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0].0, "91.231.135.155");
    assert_eq!(got[0].1, 19302);
    assert_eq!(got[1].0, "t.example");
    assert_eq!(got[1].3, "u:c");
    assert!(turn_servers(&[]).is_empty());
}

/// The address of a network that is gone cannot be bound to: a rejoin goes
/// by the one there is.
#[tokio::test(flavor = "multi_thread")]
async fn each_join_takes_the_address_there_is() {
    let Ok(now) = olc_rtc::ice::default_ipv4() else {
        return; // A machine without a network.
    };
    for (named, want) in [(None, now), (Some(LOOPBACK), LOOPBACK)] {
        let fake = FakeDion::start().await;
        // The join waits for its answer, so its peer connection stays.
        fake.set(|s| s.answer_delay = Duration::from_secs(60));
        let mut s = settings(&fake, fast());
        s.host_ip = named;
        let (session, _events) = Session::new(s).unwrap();
        session.add_video_track();
        let joining = tokio::spawn({
            let session = session.clone();
            async move { session.connect().await }
        });
        let peer = || session.generation().and_then(|g| g.peer());
        within("the peer connection", || peer().is_some()).await;
        assert_eq!(peer().unwrap().local_addr().ip(), want);
        joining.abort();
        session.shutdown().await;
    }
}

#[tokio::test]
async fn join_goes_through_the_provider_and_hands_the_engine_back() {
    let fake = FakeDion::start().await;
    let extra = BTreeMap::new();
    let joined = bounded(join(Join {
        via_provider: true,
        room: &format!("https://dion.vc/event/{SLUG}"),
        token: "",
        extra: &extra,
        provider_base: Some(fake.api.base.as_str()),
        name: "n",
        host_ip: Some(LOOPBACK),
        max_joins: 0,
    }))
    .await
    .unwrap();
    assert_eq!(joined.engine.carrier(), Carrier::Vp8);
    assert_eq!(fake.read(|s| s.registers), 1);
    assert_eq!(fake.wss_count(), 1);
    // The guest the provider made is the one that joined.
    assert_eq!(fake.read(|s| s.wss[0].0.clone()), "Bearer tok-2");
    joined.engine.close().await;
}

#[tokio::test]
async fn join_with_direct_credentials_asks_nothing_of_the_provider() {
    let fake = FakeDion::start().await;
    let extra: BTreeMap<String, String> = [
        ("event_id", "ev-0001"),
        ("slug", SLUG),
        ("api", fake.api.base.as_str()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    let joined = bounded(join(Join {
        via_provider: false,
        room: "https://dion.vc/event/x",
        token: "tok-1",
        extra: &extra,
        provider_base: None,
        name: "n",
        host_ip: Some(LOOPBACK),
        max_joins: 0,
    }))
    .await
    .unwrap();
    assert_eq!(fake.read(|s| (s.registers, s.lookups)), (0, 0));
    assert_eq!(fake.read(|s| s.wss[0].0.clone()), "Bearer tok-1");
    joined.engine.close().await;

    // No event id: refused before anything is asked.
    let bare = BTreeMap::new();
    let err = bounded(join(Join {
        via_provider: false,
        room: "r",
        token: "t",
        extra: &bare,
        provider_base: None,
        name: "n",
        host_ip: Some(LOOPBACK),
        max_joins: 0,
    }))
    .await
    .unwrap_err();
    assert_eq!(err, Error::NoEventId);
}

#[tokio::test]
async fn join_budget_is_spent_before_anything_is_asked() {
    // The only test that spends a budget: the count is the process's.
    let fake = FakeDion::start().await;
    fake.set(|s| s.wss_status = 500);
    let extra = BTreeMap::new();
    let make = |max| Join {
        via_provider: true,
        room: SLUG,
        token: "",
        extra: &extra,
        provider_base: Some(fake.api.base.as_str()),
        name: "n",
        host_ip: Some(LOOPBACK),
        max_joins: max,
    };
    // The first join is made: it fails at connect/wss, and spent the one.
    assert!(matches!(
        bounded(join(make(1))).await,
        Err(Error::WssRefused(_))
    ));
    let asked = fake.read(|s| s.registers);
    assert_eq!(
        bounded(join(make(1))).await.unwrap_err(),
        Error::JoinBudget(1)
    );
    assert_eq!(fake.read(|s| s.registers), asked, "the call was asked");
}

#[tokio::test]
async fn debug_names_no_secret() {
    let fake = FakeDion::start().await;
    let extra: BTreeMap<String, String> = [("event_id", "EVENT-SECRET"), ("slug", "SLUG-SECRET")]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let j = Join {
        via_provider: false,
        room: "https://dion.vc/event/ROOM-SECRET",
        token: "TOKEN-SECRET",
        extra: &extra,
        provider_base: Some("http://127.0.0.1:1"),
        name: "a-name",
        host_ip: None,
        max_joins: 3,
    };
    let text = format!("{j:?}");
    for secret in ["EVENT-SECRET", "SLUG-SECRET", "ROOM-SECRET", "TOKEN-SECRET"] {
        assert!(!text.contains(secret), "{text}");
    }
    assert!(text.contains("a-name"));

    let mut s = settings(&fake, fast());
    s.credentials.token = Zeroizing::new("TOKEN-SECRET".to_owned());
    let text = format!("{s:?}");
    assert!(
        !text.contains("TOKEN-SECRET") && !text.contains(SLUG),
        "{text}"
    );
    let (session, _events) = Session::new(s).unwrap();
    session.add_video_track();
    bounded(session.connect()).await.unwrap();
    let text = format!("{session:?}");
    assert!(
        !text.contains("TOKEN-SECRET") && !text.contains(&fake.session()),
        "{text}"
    );
}
