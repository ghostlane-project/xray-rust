// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The rejoin and the stall rule against `FakeDion` (`rejoin_test.go`,
//! `stall_test.go`). Waits are shortened through [`crate::Waits`]. Tests
//! that wait on a clock assert lower bounds only; the one that runs the
//! supervisor's whole backoff does it on a paused clock.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use olc_net::reconnect::Request;
use olc_vp8channel::engine::{EngineEvent, VideoEngine};
use olc_vp8channel::transport::Stream;
use tokio::sync::mpsc;

use crate::session::tests::{fast, frame, screen_request, speakers_of, up, within};
use crate::session::Session;
use crate::signal::frames;
use crate::testing::FakeDion;
use crate::Waits;

/// The next news of the session, or a failed test after `d`.
async fn news(events: &mut mpsc::Receiver<EngineEvent>, d: Duration) -> EngineEvent {
    tokio::time::timeout(d, events.recv())
        .await
        .expect("no news in time")
        .expect("the news ended")
}

async fn supervised(fake: &FakeDion, waits: Waits) -> (Arc<Session>, mpsc::Receiver<EngineEvent>) {
    let (session, events) = up(fake, waits).await;
    session.supervise();
    (session, events)
}

#[tokio::test]
async fn kicked_rejoins_with_a_fresh_guest() {
    let fake = FakeDion::start().await;
    let (session, mut events) = supervised(&fake, fast()).await;
    let first = fake.session();
    fake.kick().await;
    assert_eq!(
        news(&mut events, Duration::from_secs(20)).await,
        EngineEvent::Reconnected
    );
    // The old socket got a normal close frame.
    within("the old socket's close frame", || {
        fake.read(|s| s.close_codes.first() == Some(&1000))
    })
    .await;
    // A new guest: one registration, a new session id, a new token.
    assert_eq!(fake.read(|s| s.registers), 1);
    assert_eq!(fake.wss_count(), 2);
    assert_eq!(fake.count(frames::SUBSCRIBE), 2);
    let sockets: Vec<usize> = fake
        .all(frames::SUBSCRIBE)
        .iter()
        .map(|r| r.socket)
        .collect();
    assert_eq!(sockets, [0, 1], "a new socket for the new guest");
    let second = fake.session();
    assert_ne!(first, second);
    assert_eq!(session.session_id(), second);
    let (a, b) = fake.read(|s| (s.wss[0].clone(), s.wss[1].clone()));
    assert_eq!(
        (a.0.as_str(), b.0.as_str()),
        ("Bearer tok-1", "Bearer tok-2")
    );
    assert_ne!(a.1, b.1);
    assert_eq!(fake.count(frames::SCREEN_OFF), 0);
    within("connected after the rejoin", || session.can_send()).await;
    // Told once.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn socket_close_rejoins() {
    let fake = FakeDion::start().await;
    let (_session, mut events) = supervised(&fake, fast()).await;
    fake.close_socket().await;
    assert_eq!(
        news(&mut events, Duration::from_secs(20)).await,
        EngineEvent::Reconnected
    );
    assert_eq!(fake.wss_count(), 2);
    assert_eq!(fake.count(frames::SUBSCRIBE), 2);
}

/// DION also ends a call by closing the media on both ends with no
/// `you_kicked` (seen live twice): the rejoin follows the peer connection
/// closing.
#[tokio::test]
async fn media_closed_by_the_call_rejoins() {
    let fake = FakeDion::start().await;
    let (session, mut events) = supervised(&fake, fast()).await;
    within("DTLS up at both ends", || {
        session.can_send() && fake.peer().is_connected()
    })
    .await;
    fake.close_media();
    // The close_notify is one datagram: normally the rejoin follows in
    // under a second, and if it is lost ICE fails after about 30 s.
    assert_eq!(
        news(&mut events, Duration::from_secs(60)).await,
        EngineEvent::Reconnected
    );
    assert_eq!(fake.wss_count(), 2);
}

/// The end that lands while the previous rejoin is being announced is not
/// lost: a request is never refused for a rejoin that runs.
#[tokio::test]
async fn a_join_lost_during_the_reconnect_notice_is_rejoined() {
    let fake = FakeDion::start().await;
    let (_session, mut events) = supervised(&fake, fast()).await;
    fake.kick().await;
    assert_eq!(
        news(&mut events, Duration::from_secs(20)).await,
        EngineEvent::Reconnected
    );
    // At once, while the rejoin's own bookkeeping may still run.
    fake.kick().await;
    assert_eq!(
        news(&mut events, Duration::from_secs(20)).await,
        EngineEvent::Reconnected
    );
    assert_eq!(fake.wss_count(), 3);
}

#[tokio::test]
async fn a_join_lost_while_a_rejoin_runs_is_queued_and_a_probe_is_refused() {
    let fake = FakeDion::start().await;
    // Not supervised: nothing serves the queue.
    let (session, _events) = up(&fake, fast()).await;
    session
        .reconnecting
        .store(true, std::sync::atomic::Ordering::Release);
    let gen = session.generation().unwrap();
    assert_eq!(session.reconnect_attempt(&gen), Request::Queued);
    // The transport's own request is refused meanwhile, and a second
    // lost join coalesces.
    session.reconnect("probe");
    assert_eq!(session.reconnect_attempt(&gen), Request::Coalesced);
    // A join already torn down says nothing about the session.
    gen.teardown().await;
    assert_eq!(session.reconnect_attempt(&gen), Request::Rejected);
}

#[tokio::test]
async fn successful_rejoins_never_end_the_session() {
    let fake = FakeDion::start().await;
    let (session, mut events) = supervised(&fake, fast()).await;
    for _ in 0..12 {
        fake.kick().await;
        assert_eq!(
            news(&mut events, Duration::from_secs(30)).await,
            EngineEvent::Reconnected
        );
        within("the new join up", || session.can_send()).await;
    }
    assert_eq!(fake.wss_count(), 13);
    assert!(events.try_recv().is_err(), "the session ended");
}

/// Every attempt is refused at the guest's registration. The supervisor's
/// own backoff (2 s doubling to 30 s) runs on a paused clock, so the test
/// takes no time; only the first join and the kick are in real time.
#[tokio::test]
async fn ten_failed_rejoins_end() {
    let fake = FakeDion::start().await;
    let (_session, mut events) = supervised(&fake, fast()).await;
    fake.set(|s| s.register_status = 401);
    tokio::time::pause();
    fake.kick().await;
    let ended = news(&mut events, Duration::from_secs(3600)).await;
    assert_eq!(
        ended,
        EngineEvent::Ended("reconnect limit reached".to_owned())
    );
    // Only failures count, and the session ends once more than ten have
    // failed: eleven attempts reached the registration.
    assert_eq!(fake.read(|s| s.registers), 11);
    assert_eq!(fake.wss_count(), 1);
    assert!(events.try_recv().is_err(), "ended more than once");
}

#[tokio::test]
async fn a_closed_session_does_not_rejoin() {
    let fake = FakeDion::start().await;
    let (session, _events) = supervised(&fake, fast()).await;
    session.shutdown().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(fake.wss_count(), 1);
    assert_eq!(session.connect().await, Err(crate::Error::SessionClosed));
    assert_eq!(session.rejoin().await, Err(crate::Error::SessionClosed));
    session.reconnect("after the close");
    assert_eq!(session.rejoins_asked(), 0);
}

#[tokio::test]
async fn client_close_sends_no_switch_off() {
    let fake = FakeDion::start().await;
    let (session, _events) = supervised(&fake, fast()).await;
    session.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fake.count(frames::SCREEN_OFF), 0);
}

#[tokio::test]
async fn past_sessions_are_nothing() {
    let fake = FakeDion::start().await;
    let (_session, mut events) = supervised(&fake, fast()).await;
    let old = fake.session();
    fake.kick().await;
    assert_eq!(
        news(&mut events, Duration::from_secs(20)).await,
        EngineEvent::Reconnected
    );
    // The call keeps its old guest listed, and names it the sharer.
    let named = old.clone();
    fake.set(|s| {
        s.speakers = Some(Arc::new(move |_: &str| {
            serde_json::json!({
                "speakers": [{"session_id": named, "user_id": "u"}],
                "screensharing": {"session_id": named, "user_id": "u"},
            })
        }));
    });
    let before = fake.count(frames::SPEAKERS_STATE_REQUEST);
    fake.joined(&old, true).await;
    fake.joined("s-real", true).await;
    within("speakers state asked", || {
        fake.count(frames::SPEAKERS_STATE_REQUEST) > before
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        fake.count(frames::GET_SCREEN),
        0,
        "the client asked for its own past session"
    );
}

fn stall_waits() -> Waits {
    Waits {
        stall_after: Duration::from_millis(300),
        stale_expiry: Duration::from_secs(10),
        ..fast()
    }
}

#[tokio::test]
async fn client_drops_a_sharer_that_sends_nothing() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.speakers = Some(speakers_of("s-ghost")));
    let (session, _events) = up(&fake, stall_waits()).await;
    within("the subscription", || fake.count(frames::GET_SCREEN) == 1).await;
    within("the ghost dropped", || session.sharer() == (None, false)).await;
    // The speakers state is asked again, and the ghost still named counts
    // as nobody: no new subscription.
    let asked = fake.count(frames::SPEAKERS_STATE_REQUEST);
    within("asked again", || {
        fake.count(frames::SPEAKERS_STATE_REQUEST) > asked
    })
    .await;
    tokio::time::sleep(6 * stall_waits().screen_retry).await;
    assert_eq!(
        fake.count(frames::GET_SCREEN),
        1,
        "a stale sharer was asked for"
    );
    // A new server takes over.
    fake.set(|s| s.speakers = Some(speakers_of("s-new")));
    within("the new sharer", || fake.count(frames::GET_SCREEN) == 2).await;
    let (id, mid, _) = screen_request(&fake.all(frames::GET_SCREEN)[1]);
    assert_eq!((id.as_str(), mid.as_str()), ("s-new", "14"));
}

/// Writes the sharer's video on `mid` every 20 ms while `on` is set.
fn pump(fake: &Arc<FakeDion>, mid: usize, on: &Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
    let (fake, on) = (fake.clone(), on.clone());
    tokio::spawn(async move {
        let sample = frame(0x33, 40);
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if on.load(std::sync::atomic::Ordering::Acquire) {
                fake.send_on(mid, &sample);
            }
        }
    })
}

#[tokio::test]
async fn client_keeps_a_sharer_whose_video_arrives() {
    let fake = Arc::new(FakeDion::start().await);
    fake.set(|s| s.speakers = Some(speakers_of("s-live")));
    let (session, _events) = up(&fake, stall_waits()).await;
    within("the subscription", || fake.count(frames::GET_SCREEN) == 1).await;
    let on = Arc::new(AtomicBool::new(true));
    let pumping = pump(&fake, 14, &on);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(session.sharer(), (Some("s-live".to_owned()), true));
    pumping.abort();
}

#[tokio::test]
async fn client_restores_a_sharer_whose_video_resumes() {
    let fake = Arc::new(FakeDion::start().await);
    fake.set(|s| s.speakers = Some(speakers_of("s-live")));
    let (session, _events) = up(&fake, stall_waits()).await;
    within("the subscription", || fake.count(frames::GET_SCREEN) == 1).await;
    let on = Arc::new(AtomicBool::new(true));
    let pumping = pump(&fake, 14, &on);
    tokio::time::sleep(Duration::from_secs(1)).await;
    on.store(false, std::sync::atomic::Ordering::Release);
    within("the stall noticed", || session.sharer() == (None, false)).await;
    on.store(true, std::sync::atomic::Ordering::Release);
    within("the live sharer restored", || {
        session.sharer() == (Some("s-live".to_owned()), true)
    })
    .await;
    pumping.abort();
}

#[tokio::test]
async fn stale_mark_expires() {
    let fake = FakeDion::start().await;
    fake.set(|s| s.speakers = Some(speakers_of("s-ghost")));
    let waits = Waits {
        stall_after: Duration::from_millis(300),
        stale_expiry: Duration::from_millis(1500),
        ..fast()
    };
    let (session, _events) = up(&fake, waits).await;
    within("the subscription", || fake.count(frames::GET_SCREEN) == 1).await;
    within("the ghost dropped", || session.sharer() == (None, false)).await;
    within("the ghost asked for again after the mark expired", || {
        fake.count(frames::GET_SCREEN) >= 2
    })
    .await;
}

/// Only the screen share's own stream proves the sharer is alive: video on
/// another line must not hide a stalled sharer.
#[tokio::test]
async fn other_video_does_not_hide_a_stalled_sharer() {
    let fake = Arc::new(FakeDion::start().await);
    fake.set(|s| s.speakers = Some(speakers_of("s-ghost")));
    let (session, _events) = up(&fake, stall_waits()).await;
    within("the subscription", || fake.count(frames::GET_SCREEN) == 1).await;
    let on = Arc::new(AtomicBool::new(true));
    let pumping = pump(&fake, 16, &on);
    within("the ghost dropped while another line carries video", || {
        session.sharer() == (None, false)
    })
    .await;
    pumping.abort();
}

/// A rejoin that panics takes the supervisor's task with it: the session
/// says its end, once, and is closed, where it would otherwise take
/// requests for ever and serve none (the app would never fail over).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_supervisor_that_dies_ends_the_session() {
    let fake = FakeDion::start().await;
    let (session, mut events) = supervised(&fake, fast()).await;
    within("the session can send", || session.can_send()).await;
    session
        .trip
        .store(true, std::sync::atomic::Ordering::Release);
    session.reconnect("test");
    assert_eq!(
        news(&mut events, Duration::from_secs(20)).await,
        EngineEvent::Ended(crate::SUPERVISOR_LOST.to_owned())
    );
    assert!(!session.can_send());
    assert_eq!(crate::SUPERVISOR_LOST, "reconnect supervisor stopped");
    // Said once.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(events.try_recv().is_err(), "the end was said twice");
}

/// The task that reads a generation's peer events ends the session when it
/// dies (a handler of the transport's that panics): nothing else would see
/// that peer connection fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_that_dies_ends_the_session() {
    let fake = FakeDion::start().await;
    let (session, mut events) = up(&fake, fast()).await;
    session.set_keyframe_handler(Some(Arc::new(|| panic!("the test's handler"))));
    within("the call's keyframe request ending the session", || {
        fake.pli_camera();
        !session.can_send()
    })
    .await;
    assert_eq!(
        news(&mut events, Duration::from_secs(20)).await,
        EngineEvent::Ended(crate::WATCH_LOST.to_owned())
    );
    assert_eq!(crate::WATCH_LOST, "peer connection watch stopped");
}

/// A session its owner closed has nothing left to end: no news of a lost
/// task comes after a close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_is_not_a_lost_task() {
    let fake = FakeDion::start().await;
    let (session, mut events) = supervised(&fake, fast()).await;
    within("the session can send", || session.can_send()).await;
    session.shutdown().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(events.try_recv().is_err());
}
