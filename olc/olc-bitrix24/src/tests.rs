// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The guest's chain against the loopback fake (`bitrix24_test.go`,
//! `guest_test.go`), and the sweep of everything an error or a `Debug` text
//! says (`nolog_test.go`'s half: nothing in this crate logs).

use std::io::Write;
use std::time::Duration;

use flate2::write::GzEncoder;
use flate2::Compression;

use crate::auth::{AuthError, Credentials, Refresh, HOST_RETRY};
use crate::testing::*;

const NO_CALL: &str = r#"{"status":"success","data":{"success":false},"errors":[]}"#;

fn no_call() -> Answer {
    Answer::new(200, NO_CALL)
}

fn check_credentials(got: &Credentials) {
    assert_eq!(*got.media_url, MEDIA_URL);
    assert_eq!(*got.room_data, ROOM_DATA);
    assert_eq!(*got.origin, format!("https://{PORTAL}"));
    assert_eq!(*got.room, ROOM);
}

/// `TestGuestIssueRunsTheFourCalls`.
#[tokio::test]
async fn a_guest_issue_is_four_calls() {
    let fake = Fake::start().await;
    let guest = fake
        .guest_of("https://acme.bitrix24.ru/video/abcd1234", "Guest")
        .0;
    check_credentials(&bounded(guest.issue()).await.unwrap());
    let calls = fake.requests();
    let order: Vec<Step> = calls.iter().map(|c| c.step).collect();
    assert_eq!(
        order,
        [Step::Page, Step::Register, Step::Call, Step::Balancer]
    );
    let [page, register, call, balancer] = &calls[..] else {
        unreachable!()
    };
    assert_eq!(
        (page.method.as_str(), page.target.as_str()),
        ("GET", "/video/abcd1234")
    );
    assert_eq!(page.header("Accept-Encoding"), Some("gzip"));
    assert_eq!(
        register.body,
        format!(
            "call_auth_id=guest&videoconf_id={CONFERENCE}&call_chat_id={CHAT}&alias={ALIAS}&user_hash=&name=Guest"
        )
    );
    assert_eq!(
        call.target,
        format!("/bitrix/services/main/ajax.php?action=call.Call.tryJoinCall&sessid={SESS}")
    );
    assert_eq!(call.header("X-Bitrix-Csrf-Token"), Some(SESS));
    for c in [register, call] {
        assert_eq!(c.method, "POST");
        assert!(c.header("Cookie").unwrap().contains("PORTAL_SID=p1"));
        assert_eq!(
            c.header("Content-Type"),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(c.header("Sec-Fetch-Site"), Some("same-origin"));
        assert_eq!(c.header("Accept-Encoding"), None);
    }
    assert_eq!(balancer.target, "/v2/join?mustCreate=false");
    assert_eq!(balancer.header("Cookie"), None);
    assert_eq!(
        balancer.header("Content-Type"),
        Some("text/plain;charset=UTF-8")
    );
    assert_eq!(balancer.header("Sec-Fetch-Site"), Some("cross-site"));
    let body: serde_json::Value = serde_json::from_str(&balancer.body).unwrap();
    assert_eq!(body["userToken"], GUEST_TOKEN);
    assert_eq!(body["callToken"], CALL_TOKEN);
    assert_eq!(body["callUUID"], CALL_UUID);
    assert_eq!(body["instanceId"], crate::slb::instance_id());
    for c in &calls {
        assert_eq!(c.header("User-Agent"), Some(crate::identity::USER_AGENT));
        assert_eq!(c.header("Origin"), Some("https://acme.bitrix24.ru"));
    }
}

/// `TestTheGuestHashIsOneTunnels`: a tunnel comes back with its hash, another
/// tunnel (a probe of the same room) has none of it.
#[tokio::test]
async fn the_guest_hash_is_one_tunnels() {
    let fake = Fake::start().await;
    let ann = fake.guest("Ann");
    bounded(ann.issue()).await.unwrap();
    bounded(ann.issue()).await.unwrap();
    bounded(fake.guest("Ann").issue()).await.unwrap();
    let hashes: Vec<bool> = fake
        .of(Step::Register)
        .iter()
        .map(|r| r.body.contains(&format!("&user_hash={HASH}&")))
        .collect();
    assert_eq!(hashes, [false, true, false]);
}

#[tokio::test]
async fn the_name_goes_without_its_digits() {
    let fake = Fake::start().await;
    bounded(fake.guest("Pixel 8").issue()).await.unwrap();
    assert!(fake.of(Step::Register)[0].body.ends_with("&name=Pixel"));
}

fn csrf_refusal() -> Answer {
    Answer::new(
        401,
        format!(
            r#"{{"status":"error","data":null,"errors":[{{"code":"invalid_csrf","customData":{{"csrf":"{CSRF}"}}}}]}}"#
        ),
    )
}

/// `TestACSRFRefusalIsRetriedOnce`.
#[tokio::test]
async fn a_csrf_refusal_is_retried_once() {
    let fake = Fake::start().await;
    fake.queue(Step::Call, vec![csrf_refusal(), good(Step::Call)]);
    bounded(fake.guest("Guest").issue()).await.unwrap();
    let calls = fake.of(Step::Call);
    assert_eq!(calls.len(), 2);
    assert!(calls[1].target.ends_with(&format!("&sessid={CSRF}")));
    assert_eq!(calls[1].header("X-Bitrix-Csrf-Token"), Some(CSRF));

    let fake = Fake::start().await;
    fake.queue(Step::Call, vec![csrf_refusal()]);
    let err = bounded(fake.guest("Guest").issue()).await.unwrap_err();
    assert!(matches!(err, AuthError::Unreachable(_)), "{err:?}");
    assert_eq!(fake.of(Step::Call).len(), 2);
}

#[tokio::test]
async fn a_stalled_page_is_asked_again_on_a_new_connection() {
    let fake = Fake::start().await;
    let stalled = Answer {
        stall: true,
        ..good(Step::Page)
    };
    fake.queue(Step::Page, vec![stalled, good(Step::Page)]);
    let mut guest = fake.guest("Guest");
    guest.stall = Duration::from_millis(300);
    bounded(guest.issue()).await.unwrap();
    let pages = fake.of(Step::Page);
    assert_eq!(pages.len(), 2);
    assert_ne!(pages[0].from, pages[1].from);
}

#[tokio::test]
async fn a_page_that_always_stalls_is_given_up_after_six_tries() {
    let fake = Fake::start().await;
    fake.queue(
        Step::Page,
        vec![Answer {
            stall: true,
            ..good(Step::Page)
        }],
    );
    let mut guest = fake.guest("Guest");
    guest.stall = Duration::from_millis(200);
    let err = bounded(guest.issue()).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "bitrix24: service unreachable: conference page: no bytes arrived"
    );
    assert_eq!(fake.counts(), [6, 0, 0, 0]);
}

#[tokio::test]
async fn a_page_that_breaks_off_is_asked_again() {
    let fake = Fake::start().await;
    let cut = Answer {
        cut: true,
        ..good(Step::Page)
    };
    fake.queue(Step::Page, vec![cut.clone(), cut.clone(), good(Step::Page)]);
    bounded(fake.guest("Guest").issue()).await.unwrap();
    assert_eq!(fake.counts(), [3, 1, 1, 1]);

    let fake = Fake::start().await;
    fake.queue(Step::Page, vec![cut]);
    let err = bounded(fake.guest("Guest").issue()).await.unwrap_err();
    assert!(matches!(err, AuthError::Unreachable(_)), "{err:?}");
    assert_eq!(fake.counts(), [6, 0, 0, 0]);
}

#[tokio::test]
async fn a_slow_page_that_keeps_coming_is_not_a_stall() {
    let fake = Fake::start().await;
    fake.queue(
        Step::Page,
        vec![Answer {
            drip: 8,
            ..good(Step::Page)
        }],
    );
    let mut guest = fake.guest("Guest");
    guest.stall = Duration::from_millis(500);
    bounded(guest.issue()).await.unwrap();
    assert_eq!(fake.counts(), [1, 1, 1, 1]);
}

#[tokio::test]
async fn a_page_in_gzip_is_read() {
    let fake = Fake::start().await;
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(PAGE.as_bytes()).unwrap();
    fake.queue(
        Step::Page,
        vec![Answer::new(200, gz.finish().unwrap()).header("Content-Encoding", "gzip")],
    );
    bounded(fake.guest("Guest").issue()).await.unwrap();

    fake.queue(
        Step::Page,
        vec![Answer::new(200, "not gzip").header("Content-Encoding", "gzip")],
    );
    let err = bounded(fake.guest("Guest").issue()).await.unwrap_err();
    assert!(matches!(err, AuthError::Unreachable(_)), "{err:?}");
}

/// `TestARejoinUsesThePageItHas`.
#[tokio::test]
async fn a_rejoin_uses_the_page_it_has() {
    let fake = Fake::start().await;
    let guest = fake.guest("Guest");
    bounded(guest.issue()).await.unwrap();
    fake.queue(Step::Call, vec![csrf_refusal(), good(Step::Call)]);
    bounded(guest.issue()).await.unwrap();
    assert_eq!(fake.counts(), [1, 2, 3, 2]);
}

/// `TestAStepThatFailsOnAKeptPageReadsThePageAgain`.
#[tokio::test]
async fn a_step_that_fails_on_a_kept_page_reads_the_page_again() {
    let log = crate::session_tests::Capture::start(true);
    let fake = Fake::start().await;
    let guest = fake.guest("Guest");
    bounded(guest.issue()).await.unwrap();
    fake.queue(
        Step::Register,
        vec![Answer::new(500, ""), good(Step::Register)],
    );
    bounded(guest.issue()).await.unwrap();
    assert_eq!(fake.counts(), [2, 3, 2, 2]);
    // The failure that was passed over is said once, in the error's own
    // masked words.
    let said: Vec<String> = log
        .lines()
        .into_iter()
        .filter(|l| l.contains("once more from the page"))
        .collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].contains("register") && said[0].contains("500"),
        "{said:?}"
    );
    assert!(
        !said[0].contains("acme") && !said[0].contains("abcd1234"),
        "{said:?}"
    );

    fake.queue(Step::Register, vec![Answer::new(400, "")]);
    fake.queue(Step::Page, vec![Answer::new(404, "")]);
    let err = bounded(guest.issue()).await.unwrap_err();
    assert!(matches!(err, AuthError::ConferenceGone(_)), "{err:?}");
    assert_eq!(fake.counts(), [3, 4, 2, 2]);
}

/// `TestAGuestWaitsForItsHost`.
#[tokio::test]
async fn a_guest_waits_for_its_host() {
    let fake = Fake::start().await;
    let mut answers = vec![no_call(); 5];
    answers.push(good(Step::Call));
    fake.queue(Step::Call, answers);
    let (guest, clock) = fake.guest_of(ROOM, "Guest");
    bounded(guest.issue()).await.unwrap();
    assert_eq!(clock.lock().unwrap().waits, vec![HOST_RETRY; 5]);
    assert_eq!(fake.counts(), [1, 1, 6, 1]);
}

/// `TestAGuestGivesUpOnItsHostAfterAMinute`.
#[tokio::test]
async fn a_guest_gives_up_on_its_host_after_a_minute() {
    let fake = Fake::start().await;
    fake.queue(Step::Call, vec![no_call()]);
    let (guest, clock) = fake.guest_of(ROOM, "Guest");
    let err = bounded(guest.issue()).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "bitrix24: no host in the call: join call: no call to join"
    );
    assert_eq!(clock.lock().unwrap().waits.len(), 20);
    assert_eq!(fake.counts(), [1, 1, 21, 0]);
    // A page that led to no host for a minute is not kept.
    bounded(guest.issue()).await.unwrap_err();
    assert_eq!(fake.counts(), [2, 2, 42, 0]);
}

/// `TestTheBalancersNoIsWaitedOnToo`.
#[tokio::test]
async fn the_balancers_no_is_waited_on_too() {
    let fake = Fake::start().await;
    fake.queue(
        Step::Balancer,
        vec![
            Answer::new(404, ""),
            Answer::new(404, ""),
            good(Step::Balancer),
        ],
    );
    bounded(fake.guest("Guest").issue()).await.unwrap();
    assert_eq!(fake.counts(), [1, 1, 3, 3]);
}

/// `TestATokenRefusedWhileWaitingIsAskedForAgain`.
#[tokio::test]
async fn a_token_refused_while_waiting_is_asked_for_again() {
    let fake = Fake::start().await;
    fake.queue(
        Step::Call,
        vec![
            no_call(),
            Answer::new(401, r#"{"status":"error"}"#),
            good(Step::Call),
        ],
    );
    bounded(fake.guest("Guest").issue()).await.unwrap();
    assert_eq!(fake.counts(), [2, 2, 3, 1]);
}

/// `TestAWaitForTheHostEndsWithItsContext`: here, with its future.
#[tokio::test]
async fn a_wait_for_the_host_ends_with_its_future() {
    let fake = Fake::start().await;
    fake.queue(Step::Call, vec![no_call()]);
    let mut guest = fake.guest("Guest");
    guest.clock = None;
    let cut = tokio::time::timeout(Duration::from_millis(300), guest.issue()).await;
    assert!(cut.is_err());
    assert_eq!(fake.counts(), [1, 1, 1, 0]);
}

/// `TestErrorsNameNothing` and the sweep: every step refusing with a body
/// that echoes what it knows, a lookup that fails and a port that is closed.
#[tokio::test]
async fn no_error_or_debug_text_names_anything() {
    let secrets = [
        "acme",
        ALIAS,
        CHAT,
        CONFERENCE,
        "eyJ",
        ROOM_DATA,
        "cm9vbS1kYXRh",
        "0123456789abcdef",
        "fedcba98",
        HASH,
        CALL_UUID,
        "media.example",
        "127.0.0.1",
    ];
    let echo = format!(
        "{ROOM} {CHAT} {CONFERENCE} {SESS} {CSRF} {HASH} {CALL_TOKEN} {GUEST_TOKEN} {MEDIA_URL} {{\"roomData\":\"{ROOM_DATA}\"}}"
    );
    let mut texts = Vec::new();
    for step in [Step::Page, Step::Register, Step::Call, Step::Balancer] {
        for (status, body) in [
            (403, echo.clone()),
            (500, echo.clone()),
            (200, format!("<{echo}>")),
            (200, format!(r#"{{"x":"{echo}"}}"#)),
            (
                200,
                format!(r#"{{"status":"{echo}","result":{{"userToken":["{echo}"]}}}}"#),
            ),
            (302, echo.clone()),
        ] {
            let fake = Fake::start().await;
            fake.queue(step, vec![Answer::new(status, body)]);
            let guest = fake.guest("Guest");
            let err = bounded(guest.issue()).await.unwrap_err();
            texts.push(format!("{err} {err:?} {guest:?}"));
        }
    }
    // Closed, then a name that does not resolve.
    let closed = {
        let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        ln.local_addr().unwrap()
    };
    for base in [
        format!("http://{closed}"),
        "http://acme.bitrix24.invalid".to_owned(),
    ] {
        let guest = Refresh::new(ROOM, "Guest", String::new)
            .unwrap()
            .with_endpoints(&base, &base);
        let err = bounded(guest.issue()).await.unwrap_err();
        assert!(matches!(err, AuthError::Unreachable(_)), "{err:?}");
        texts.push(format!("{err} {err:?} {guest:?}"));
    }
    let fake = Fake::start().await;
    let creds = bounded(fake.guest("Guest").issue()).await.unwrap();
    texts.push(format!("{creds:?}"));
    texts.push(format!(
        "{:?}",
        crate::guest::read_guest_page(PAGE.as_bytes())
    ));
    for text in texts {
        for secret in secrets {
            assert!(!text.contains(secret), "{text} holds {secret}");
        }
    }
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(bytes).unwrap();
    gz.finish().unwrap()
}

/// The page is 95 127 bytes with gzip and 326 450 decoded (two conferences):
/// one over 2 MiB decoded, or over 1 MiB as it comes, is refused.
#[tokio::test]
async fn a_page_over_its_cap_is_refused() {
    let big = [
        Answer::new(200, gzip(&vec![b' '; (2 << 20) + 1])).header("Content-Encoding", "gzip"),
        Answer::new(200, vec![b' '; (1 << 20) + 1]),
    ];
    for answer in big {
        let fake = Fake::start().await;
        fake.queue(Step::Page, vec![answer]);
        let e = bounded(fake.guest("Guest").issue()).await.unwrap_err();
        assert!(e.to_string().contains("too large"), "{e}");
    }
}

/// A status that is not 200 is read as itself, whatever its body says it is
/// encoded in.
#[tokio::test]
async fn a_404_that_names_gzip_and_has_no_body_is_a_gone_conference() {
    let fake = Fake::start().await;
    fake.queue(
        Step::Page,
        vec![Answer::new(404, "").header("Content-Encoding", "gzip")],
    );
    let e = bounded(fake.guest("Guest").issue()).await.unwrap_err();
    assert!(matches!(e, AuthError::ConferenceGone(_)), "{e}");
}

/// A page field is kept between joins: one over 4096 bytes is not taken.
#[tokio::test]
async fn a_page_with_a_field_over_its_bound_is_not_read() {
    let fake = Fake::start().await;
    let page = good(Step::Page);
    let long = String::from_utf8(page.body.clone())
        .unwrap()
        .replace("abcd1234", &"a".repeat(4097));
    fake.queue(Step::Page, vec![Answer::new(200, long)]);
    let e = bounded(fake.guest("Guest").issue()).await.unwrap_err();
    assert!(e.to_string().contains("page"), "{e}");
}

/// A page some times the measured size is read: in gzip up to 2 MiB decoded,
/// uncompressed up to 1 MiB.
#[tokio::test]
async fn a_page_under_its_cap_is_read() {
    let padded = |len: usize| {
        let mut body = good(Step::Page).body;
        body.resize(len, b' ');
        body
    };
    let pages = [
        Answer::new(200, gzip(&padded(3 << 19))).header("Content-Encoding", "gzip"),
        Answer::new(200, padded(700 << 10)),
    ];
    for answer in pages {
        let fake = Fake::start().await;
        fake.queue(Step::Page, vec![answer]);
        check_credentials(&bounded(fake.guest("Guest").issue()).await.unwrap());
    }
}

/// A guest hash over a cookie's bound is not kept for the next join.
#[tokio::test]
async fn a_guest_hash_over_its_bound_is_skipped() {
    let fake = Fake::start().await;
    let long = "f".repeat(4097);
    let mut answer = good(Step::Register);
    answer.headers = vec![(
        "Set-Cookie".to_owned(),
        format!("BITRIX_CALL_HASH={long}; Path=/"),
    )];
    fake.queue(Step::Register, vec![answer]);
    let guest = fake.guest("Ann");
    bounded(guest.issue()).await.unwrap();
    bounded(guest.issue()).await.unwrap();
    let registers = fake.of(Step::Register);
    assert!(registers[1].body.contains("&user_hash=&"));
}

/// Register, tryJoinCall and the load balancer's call, at an address that
/// goes silent where `mute` says, each succeed by the other address within
/// `limit`; the fake has each request once.
#[cfg(target_os = "linux")]
async fn a_silent_address_is_left(mute: Mute, limit: Duration) {
    crate::fakesfu::plain_streams();
    // The page comes by the front, so the next calls go there first.
    for forwards in [1, 2, 3] {
        let fake = Fake::start().await;
        let port: u16 = fake.base.rsplit(':').next().unwrap().parse().unwrap();
        let silent = front(port, forwards, mute).await;
        let base = format!("https://127.0.0.1:{port}");
        let guest = fake
            .guest("Guest")
            .with_endpoints(&base, &format!("{base}/v2/join"));
        guest.known().fix(
            &format!("127.0.0.1:{port}"),
            &[FRONT, "127.0.0.1".parse().unwrap()],
        );
        let began = std::time::Instant::now();
        check_credentials(&bounded(guest.issue()).await.unwrap());
        let took = began.elapsed();
        assert!(took < limit, "{forwards}: {took:?}");
        assert_eq!(silent.load(std::sync::atomic::Ordering::Acquire), 1);
        assert_eq!(fake.counts(), [1, 1, 1, 1], "{forwards}");
    }
}

/// An address that takes the hello and says nothing is left after four
/// seconds, nothing of a request sent to it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_silent_handshake_costs_a_call_four_seconds() {
    a_silent_address_is_left(Mute::Hello, Duration::from_secs(6)).await;
}

/// An address that takes the request and says nothing is left after five.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_silent_answer_costs_a_call_five_seconds() {
    a_silent_address_is_left(Mute::Request, Duration::from_secs(7)).await;
}

/// An answer that keeps coming is read to its end, however slowly: the request
/// is not sent again.
#[tokio::test]
async fn a_slow_answer_is_not_asked_twice() {
    let fake = Fake::start().await;
    let mut slow = good(Step::Register);
    slow.body.resize(600, b' ');
    slow.drip = 60;
    fake.queue(Step::Register, vec![slow]);
    let began = std::time::Instant::now();
    check_credentials(&bounded(fake.guest("Guest").issue()).await.unwrap());
    assert!(began.elapsed() > crate::auth::ANSWER_WAIT);
    assert_eq!(fake.counts(), [1, 1, 1, 1]);
}

/// A call that fails leaves nothing learnt of any address.
#[tokio::test]
async fn a_failed_call_clears_what_was_learnt() {
    let fake = Fake::start().await;
    fake.queue(Step::Balancer, vec![Answer::new(500, "no")]);
    let guest = fake.guest("Guest");
    bounded(guest.issue()).await.unwrap_err();
    assert!(guest.known().is_empty());
}

/// A guest file of one test's own, removed when dropped.
struct GuestFile(std::path::PathBuf);

impl GuestFile {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "olc-bitrix24-guests-{}-{name}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }

    fn store(&self) -> std::sync::Arc<olc_net::guests::GuestStore> {
        std::sync::Arc::new(olc_net::guests::GuestStore::new(&self.0))
    }
}

impl Drop for GuestFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

const SLOT_0: &str = "bitrix24\nacme.bitrix24.ru/abcd1234\n0";
const SLOT_1: &str = "bitrix24\nacme.bitrix24.ru/abcd1234\n1";
const HASH_2: &str = "1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e";

fn registered(hash: Option<&str>) -> Answer {
    let answer = Answer::new(
        200,
        format!(r#"{{"result":{{"userToken":"{GUEST_TOKEN}"}}}}"#),
    );
    match hash {
        Some(hash) => answer.header("Set-Cookie", &format!("BITRIX_CALL_HASH={hash}; Path=/")),
        None => answer,
    }
}

/// The `user_hash` of every register so far.
fn sent(fake: &Fake) -> Vec<String> {
    fake.of(Step::Register)
        .iter()
        .map(|r| {
            let (_, rest) = r.body.split_once("&user_hash=").unwrap();
            rest.split('&').next().unwrap().to_owned()
        })
        .collect()
}

fn kept(file: &GuestFile, key: &str) -> Option<String> {
    file.store().get(key).map(|v| v.to_string())
}

/// The next start of the program is the same portal user.
#[tokio::test]
async fn a_second_start_sends_the_stored_hash() {
    let file = GuestFile::new("start");
    let fake = Fake::start().await;
    bounded(fake.guest("Ann").with_store(file.store()).issue())
        .await
        .unwrap();
    assert_eq!(kept(&file, SLOT_0).as_deref(), Some(HASH));
    bounded(fake.guest("Ann").with_store(file.store()).issue())
        .await
        .unwrap();
    assert_eq!(sent(&fake), ["", HASH]);
}

/// The media server puts out the first of two sessions of one user: a check
/// beside a tunnel is another user.
#[tokio::test]
async fn a_check_uses_another_guest_than_the_tunnel() {
    let file = GuestFile::new("check");
    let fake = Fake::start().await;
    fake.queue(
        Step::Register,
        vec![
            registered(Some(HASH)),
            registered(Some(HASH_2)),
            registered(Some(HASH_2)),
            registered(Some(HASH)),
        ],
    );
    let tunnel = || fake.guest("Ann").with_store(file.store());
    let check = || fake.guest("Ann").with_store(file.store()).probe();
    bounded(tunnel().issue()).await.unwrap();
    bounded(check().issue()).await.unwrap();
    bounded(check().issue()).await.unwrap();
    bounded(tunnel().issue()).await.unwrap();
    assert_eq!(sent(&fake), ["", "", HASH_2, HASH]);
    assert_eq!(kept(&file, SLOT_0).as_deref(), Some(HASH));
    assert_eq!(kept(&file, SLOT_1).as_deref(), Some(HASH_2));
}

#[tokio::test]
async fn a_refused_hash_is_dropped_and_the_join_goes_on() {
    for (status, new) in [(401, Some(HASH_2)), (200, None)] {
        let file = GuestFile::new("refused");
        file.store().put(SLOT_0, "0ld0ld0ld");
        let fake = Fake::start().await;
        fake.queue(
            Step::Register,
            vec![
                Answer::new(status, r#"{"error":"nope","error_description":"no"}"#),
                registered(new),
            ],
        );
        bounded(fake.guest("Ann").with_store(file.store()).issue())
            .await
            .unwrap();
        assert_eq!(sent(&fake), ["0ld0ld0ld", ""]);
        assert_eq!(kept(&file, SLOT_0).as_deref(), new);
    }
}

/// A refusal that stands without the hash too, and a portal in trouble, say
/// nothing about the hash: it stays.
#[tokio::test]
async fn a_hash_is_not_dropped_for_a_failure_that_is_not_its_own() {
    for (status, body, asks) in [
        (401, r#"{"error":"nope"}"#, 2),
        (503, r#"{"error":"QUERY_LIMIT_EXCEEDED"}"#, 1),
        (429, "slow down", 1),
        (200, "<html>", 1),
    ] {
        let file = GuestFile::new("stays");
        file.store().put(SLOT_0, HASH);
        let fake = Fake::start().await;
        fake.queue(Step::Register, vec![Answer::new(status, body)]);
        let err = bounded(fake.guest("Ann").with_store(file.store()).issue())
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Unreachable(_)), "{err:?}");
        assert_eq!(fake.of(Step::Register).len(), asks, "{status}");
        assert_eq!(kept(&file, SLOT_0).as_deref(), Some(HASH), "{status}");
    }
}

/// The portal's word for a refused join ends the error; anything that is not
/// a short name or a number is not repeated.
#[tokio::test]
async fn a_refused_join_names_the_portals_code() {
    for (errors, want) in [
        (
            r#"[{"code":"user_limit_reached","customData":[]}]"#,
            "refused: user_limit_reached",
        ),
        (r#"[{"code":100,"customData":[]}]"#, "refused: 100"),
        (
            r#"[{"code":"see https://acme"}]"#,
            "refused: an unknown code",
        ),
        (r#"[{"code":1234}]"#, "refused: an unknown code"),
        (r#"[{}]"#, "refused: an unknown code"),
        ("[]", "refused"),
    ] {
        let fake = Fake::start().await;
        fake.queue(
            Step::Call,
            vec![Answer::new(
                200,
                format!(r#"{{"status":"error","data":null,"errors":{errors}}}"#),
            )],
        );
        let err = bounded(fake.guest("Ann").issue()).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("bitrix24: service unreachable: join call: {want}")
        );
    }
}

/// A refusal on a kept page may be the page's: the page is read again before
/// the guest is given up.
#[tokio::test]
async fn a_hash_is_kept_when_only_the_kept_page_was_refused() {
    let file = GuestFile::new("kept-page");
    let fake = Fake::start().await;
    let guest = fake.guest("Ann").with_store(file.store());
    bounded(guest.issue()).await.unwrap();
    fake.queue(
        Step::Register,
        vec![Answer::new(400, ""), good(Step::Register)],
    );
    bounded(guest.issue()).await.unwrap();
    assert_eq!(sent(&fake), ["", HASH, HASH]);
    assert_eq!(fake.counts()[0], 2);
}

/// One sign-in against a service 50 ms a round trip away: one connection a
/// host, the balancer's dialled as the issue begins.
#[tokio::test]
async fn a_sign_in_keeps_its_connections() {
    let rtt = Duration::from_millis(50);
    let trips = olc_net::testfront::fewest_trips(6, || async {
        let fake = Fake::start().await;
        let portal = olc_net::testfront::Front::start(&fake.base, rtt).await;
        let balancer = olc_net::testfront::Front::start(&fake.base, rtt).await;
        let refresh = Refresh::new(ROOM, "Name", || "Guest".to_owned())
            .unwrap()
            .with_endpoints(&portal.base, &format!("{}/v2/join", balancer.base));
        let began = std::time::Instant::now();
        bounded(refresh.issue()).await.unwrap();
        let trips = began.elapsed().as_millis() / rtt.as_millis();
        eprintln!("bitrix24 sign-in: {trips} round trips");
        assert_eq!((portal.connections(), portal.requests()), (1, 3));
        assert_eq!((balancer.connections(), balancer.requests()), (1, 1));
        trips
    })
    .await;
    assert!((5..=6).contains(&trips), "{trips}");
}
