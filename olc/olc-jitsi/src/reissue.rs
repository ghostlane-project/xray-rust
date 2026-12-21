// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Fresh credentials before every join (`internal/engine/jitsi/reissue.go`):
//! a Kontur Talk guest's token and conference end with the conference, so a
//! rejoin and a full reconnect ask the layer above for new ones and join
//! with those. A session without a refresh keeps its target.
//!
//! Nothing is applied unless every value passes: a host and a room are
//! required, the signalling URL goes through [`check_signal_url`], and a
//! refresh never turns a plain session into a Talk one or back. The errors
//! name no value: the cause the refresh gave is cut of every secret the
//! session holds ([`Withhold`]).
//!
//! Memory: one [`Target`] is replaced per join; the refresh is cut at
//! [`CREDENTIAL_REFRESH_TIMEOUT`], so nothing waits for it for ever.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::nick::normalise_host;
use crate::session::{RejoinError, Sh};
use crate::signal::{check_signal_url, Credentials, Target};
use crate::withhold::Withhold;
use zeroize::Zeroizing;

/// What a refresh gives: credentials, or why not. The text is withheld
/// before anyone sees it.
pub type RefreshFuture = Pin<Box<dyn Future<Output = Result<Credentials, String>> + Send>>;

/// Asks the layer above for new credentials (`engine.Config.Refresh`).
pub type Refresh = Arc<dyn Fn() -> RefreshFuture + Send + Sync>;

/// How long one issue of fresh credentials may take
/// (`credentialRefreshTimeout`).
pub const CREDENTIAL_REFRESH_TIMEOUT: Duration = Duration::from_secs(15);

fn failed(text: &str) -> RejoinError {
    RejoinError::Failed(format!("jitsi: credentials: {text}"))
}

/// The refresh's answer as the target a join uses, or why it is refused
/// (`refreshCredentials` without the storing): `current` is what the
/// session joined with, so a flip between plain and Talk is seen.
///
/// # Errors
/// [`RejoinError::Failed`] with `jitsi: credentials: <cause>`.
pub(crate) async fn issue(refresh: &Refresh, current: &Target) -> Result<Target, RejoinError> {
    let creds = match tokio::time::timeout(CREDENTIAL_REFRESH_TIMEOUT, refresh()).await {
        Err(_) => return Err(failed("context deadline exceeded")),
        Ok(Err(cause)) => return Err(failed(&Withhold::of(current).text(&cause))),
        Ok(Ok(creds)) => creds,
    };
    let host = normalise_host(&creds.host);
    if host.is_empty() {
        return Err(failed("jitsi host required"));
    }
    let room = creds.room.trim();
    if room.is_empty() {
        return Err(failed("jitsi room required"));
    }
    let signal = creds.signal.trim();
    check_signal_url(signal).map_err(|e| failed(&e.to_string()))?;
    // A refresh never turns a plain session into a Talk one or back: the
    // log wording follows the signalling URL.
    if current.signal.is_some() == signal.is_empty() {
        return Err(failed("jitsi signalling URL refused"));
    }
    Ok(Target {
        host: Zeroizing::new(host.to_owned()),
        room: Zeroizing::new(room.to_owned()),
        signal: (!signal.is_empty()).then(|| Zeroizing::new(signal.to_owned())),
    })
}

/// Asks the session's refresh for credentials before a join and replaces
/// its target with them; a session without a refresh keeps what it has.
///
/// # Errors
/// [`issue`]'s; the target is then as it was.
pub(crate) async fn refresh_target(sh: &Sh) -> Result<(), RejoinError> {
    let Some(refresh) = &sh.cfg.refresh else {
        return Ok(());
    };
    let current = sh.target();
    let next = issue(refresh, &current).await?;
    sh.set_target(next);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::join::tests::Opts;
    use crate::session::{full_reconnect, rejoin};
    use crate::talk_e2e::{
        conference, connect, fake, queries, query, quick_times, said, signal_url, until, upgrades,
        Issuer, HOST,
    };

    /// A refresh that gives these values.
    fn giving(host: &'static str, room: &'static str, signal: &'static str) -> Refresh {
        Arc::new(move || {
            Box::pin(async move {
                Ok(Credentials {
                    host: Zeroizing::new(host.to_owned()),
                    room: Zeroizing::new(room.to_owned()),
                    signal: Zeroizing::new(signal.to_owned()),
                    frame: "seq1".to_owned(),
                })
            })
        })
    }

    fn talk_target() -> Target {
        Target {
            host: Zeroizing::new(HOST.to_owned()),
            room: Zeroizing::new(conference(0)),
            signal: Some(Zeroizing::new(signal_url(0))),
        }
    }

    fn plain_target() -> Target {
        Target {
            host: Zeroizing::new("meet.example".to_owned()),
            room: Zeroizing::new("secret-room".to_owned()),
            signal: None,
        }
    }

    fn refused(r: Result<Target, RejoinError>) -> String {
        match r {
            Err(RejoinError::Failed(t)) => t,
            other => panic!("not a failed refresh: {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn without_refresh_a_rejoin_uses_the_same_credentials() {
        let f = fake(Opts::default()).await;
        let (session, _r) = connect(&f, None, quick_times()).await;
        session.reconnect("test");
        until("the rejoin's two joins", || upgrades(&f) >= 3).await;
        for q in queries(&f) {
            assert_eq!(q, query(0));
        }
        session.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rejoin_issues_fresh_credentials() {
        let f = fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = connect(&f, Some(issuer.refresh()), quick_times()).await;
        session.reconnect("test");
        until("a join after each issue", || upgrades(&f) >= 3).await;
        // The rejoin issued, found nobody, and the full reconnect issued
        // again: two issues, each joined with.
        assert_eq!(issuer.calls(), 2);
        assert_eq!(queries(&f)[1..3], [query(2), query(3)]);
        session.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_reconnect_issues_fresh_credentials() {
        let f = fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = connect(&f, Some(issuer.refresh()), quick_times()).await;
        let r = full_reconnect(session.sh_for_test()).await;
        assert_eq!(r, Err(RejoinError::NoPeer), "alone in the room it parks");
        assert_eq!(issuer.calls(), 1);
        assert_eq!(queries(&f), [query(0), query(2)]);
        session.close().await;
    }

    /// A wait on a connection the session took down itself must not ask for
    /// a rejoin. Aborting the wait does not stop a poll already running on
    /// another thread, which sees the connection close and used to ask for a
    /// second set of credentials for the one full reconnect. Here the wait is
    /// not aborted at all, the worst case of that race.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wait_on_a_connection_the_session_took_down_asks_for_no_rejoin() {
        let f = fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = connect(&f, Some(issuer.refresh()), quick_times()).await;
        let sh = session.sh_for_test().clone();
        let conn = session.live_conn_for_test().expect("a live connection");
        let epoch = session.retired_for_test();
        let stray = tokio::spawn(crate::session::wait_for_offer(
            sh.clone(),
            conn,
            Vec::new(),
            epoch,
        ));
        crate::session::teardown(&sh).await;
        tokio::time::timeout(Duration::from_secs(5), stray)
            .await
            .expect("the wait ends with its connection")
            .unwrap();
        // The request, had there been one, is served at once: the supervisor
        // issues before its join. Give it far longer than it needs.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(issuer.calls(), 0, "a closed connection asked for a rejoin");
        session.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rejoin_follows_a_new_conference_id() {
        let f = fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = connect(&f, Some(issuer.refresh()), quick_times()).await;
        let _ = full_reconnect(session.sh_for_test()).await;
        let muc = |n: usize| format!("{}@muc.meet.jitsi/", conference(n));
        assert!(said(&f, 0, &muc(0)), "the first join names the first");
        assert!(said(&f, 1, &muc(2)), "the second names the second");
        assert!(!said(&f, 1, &muc(0)));
        let t = session.sh_for_test().target();
        assert_eq!(*t.room, conference(2));
        assert_eq!(
            t.signal.as_deref().map(String::as_str),
            Some(signal_url(2).as_str())
        );
        session.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refresh_that_fails_joins_nothing() {
        let f = fake(Opts::default()).await;
        let failing: Refresh = Arc::new(|| {
            Box::pin(async { Err(format!("unreachable for {HOST} and {}", conference(0))) })
        });
        let (session, _r) = connect(&f, Some(failing), quick_times()).await;
        let before = session.sh_for_test().target();
        let err = rejoin(session.sh_for_test()).await.unwrap_err();
        let RejoinError::Failed(text) = &err else {
            panic!("{err:?}")
        };
        assert_eq!(
            text,
            "jitsi: credentials: unreachable for <space> and <conference>"
        );
        // One counted failure: the supervisor's non-failure is the parked
        // room alone.
        assert_ne!(err, RejoinError::NoPeer);
        assert_eq!(upgrades(&f), 1, "nothing was joined");
        let after = session.sh_for_test().target();
        assert_eq!(
            (&*before.host, &*before.room, before.signal.as_deref()),
            (&*after.host, &*after.room, after.signal.as_deref()),
            "a failed refresh changed the target"
        );
        session.close().await;
    }

    #[tokio::test]
    async fn a_refresh_without_a_room_is_refused() {
        let r = giving(
            HOST,
            "  ",
            "wss://acme.ktalk.ru/x?sessionToken=tok-2123456789abcdef",
        );
        let text = refused(issue(&r, &talk_target()).await);
        assert_eq!(text, "jitsi: credentials: jitsi room required");
        let r = giving("  ", "zzzzzzzzzzzz", "");
        let text = refused(issue(&r, &plain_target()).await);
        assert_eq!(text, "jitsi: credentials: jitsi host required");
    }

    #[tokio::test]
    async fn a_refreshed_signal_url_goes_through_the_same_check() {
        const EVIL: &str = "wss://acme.ktalk.ru/x?a=b';config.hosts.domain='evil";
        let r = giving("other.ktalk.ru", "zzzzzzzzzzzz", EVIL);
        let text = refused(issue(&r, &talk_target()).await);
        assert_eq!(text, "jitsi: credentials: jitsi signalling URL refused");
        for leak in [EVIL, "evil", "acme", "tok-", "zzzz", "other"] {
            assert!(!text.contains(leak), "the error echoes {leak}: {text}");
        }
    }

    #[tokio::test]
    async fn a_refresh_cannot_add_or_drop_the_signalling_url() {
        let with = giving(
            "other.ktalk.ru",
            "zzzzzzzzzzzz",
            "wss://other.ktalk.ru/x?sessionToken=tok-2123456789abcdef",
        );
        let without = giving("other.ktalk.ru", "zzzzzzzzzzzz", "");
        let text = refused(issue(&with, &plain_target()).await);
        assert_eq!(text, "jitsi: credentials: jitsi signalling URL refused");
        let text = refused(issue(&without, &talk_target()).await);
        assert_eq!(text, "jitsi: credentials: jitsi signalling URL refused");
        // The same kind passes, and a host is cut to its name.
        let ok = giving(
            "https://other.ktalk.ru/",
            " zzzzzzzzzzzz ",
            "wss://other.ktalk.ru/x?sessionToken=tok-2123456789abcdef",
        );
        let t = issue(&ok, &talk_target()).await.unwrap();
        assert_eq!(
            (&*t.host, &*t.room),
            (&"other.ktalk.ru".to_owned(), &"zzzzzzzzzzzz".to_owned())
        );
        assert!(t.signal.is_some());
    }

    /// The service ending the conference closes the bridge; the rejoin that
    /// follows asks for credentials before it joins.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_service_ending_the_conference_issues_before_the_rejoin() {
        let f = fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = connect(&f, Some(issuer.refresh()), quick_times()).await;
        // The bridge closing, as the room's end shows to the receive loop.
        let b = session.bridge();
        assert!(!b.deliver(b.generation(), None));
        until("the second join", || upgrades(&f) >= 2).await;
        assert!(issuer.calls() >= 1, "no issue before the rejoin joined");
        assert_eq!(queries(&f)[1], query(2));
        assert!(
            queries(&f)
                .iter()
                .skip(1)
                .all(|q| !q.contains("0123456789abcdef")),
            "a rejoin carried the original token"
        );
        session.close().await;
    }

    /// A refresh that never answers is cut at 15 s, and says so without a
    /// value.
    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_hangs_is_cut_at_fifteen_seconds() {
        let hung: Refresh = Arc::new(|| Box::pin(std::future::pending()));
        let t0 = tokio::time::Instant::now();
        let text = refused(issue(&hung, &talk_target()).await);
        assert_eq!(text, "jitsi: credentials: context deadline exceeded");
        assert_eq!(t0.elapsed(), CREDENTIAL_REFRESH_TIMEOUT);
        assert_eq!(CREDENTIAL_REFRESH_TIMEOUT, Duration::from_secs(15));
    }

    #[test]
    fn the_cause_is_withheld_of_every_value_the_session_holds() {
        let t = talk_target();
        let cause = format!(
            "{} {} {} {}",
            signal_url(0),
            conference(0),
            HOST,
            crate::talk_e2e::TOKEN0
        );
        let out = Withhold::of(&t).text(&cause);
        for secret in ["acme", "abcdefghijkl", "tok-0123"] {
            assert!(!out.contains(secret), "{out}");
        }
    }
}
