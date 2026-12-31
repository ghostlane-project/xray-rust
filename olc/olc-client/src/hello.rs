// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The hello race (`openControlStreamTimeout`, link.go:180-330): the first
//! stream opens once this side's path takes its SYN (at most `timeout`),
//! then a hello goes out on a fresh stream with a fresh challenge every
//! [`HELLO_RESEND_INTERVAL`], at most [`MAX_HELLO_ATTEMPTS`] streams, all
//! under one deadline `timeout` after the first. The first welcome wins and
//! the other streams are closed; an answer that is not a welcome (a reject,
//! a version mismatch, a malformed reply) ends the race, since another hello
//! would get the same one.
//!
//! Each hello offers a key share of its own ([`Offer`]). With a pinned
//! server nothing but its proven welcome decides the race: anyone holding the
//! room key can answer a hello, and end the stream it came on. The hellos go
//! on at their interval, however soon the streams end, since hellos sent as
//! fast as somebody ends them would be used up before the server has answered
//! one. How they were answered is what the race reports when nobody won it.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use olc_smux::{Session, Stream};
use olc_wire::framing::ReadError;
use olc_wire::handshake::{HandshakeError, Offer, Reply, ServerKey, Welcome, MAX_MESSAGE_SIZE};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub use olc_wire::handshake::{DEFAULT_TIMEOUT, HELLO_RESEND_INTERVAL, MAX_HELLO_ATTEMPTS};

use crate::frames::read_frame;

/// Why the race found no session.
#[derive(Debug, thiserror::Error)]
pub enum HelloError {
    /// The first stream did not open (`open control stream: …`).
    #[error("open control stream: {0}")]
    Open(String),
    /// The hello could not be written.
    #[error("send hello: {0}")]
    Send(#[source] io::Error),
    /// The reply ended the handshake, Go's error.
    #[error("{0}")]
    Reply(#[source] HandshakeError),
    /// The deadline passed with no answer: smux's deadline on the stream.
    #[error("read welcome: read hdr: timeout")]
    Timeout,
    /// The run ended.
    #[error("context canceled")]
    Cancelled,
}

impl HelloError {
    /// `helloAnswered`: the peer replied, however badly; another hello would
    /// get the same answer.
    pub fn answered(&self) -> bool {
        match self {
            Self::Reply(e) => matches!(
                e,
                HandshakeError::Rejected(_)
                    | HandshakeError::ProtocolVersion(_)
                    | HandshakeError::UnexpectedMessage(_)
                    | HandshakeError::ChallengeMismatch
                    | HandshakeError::Read(ReadError::TooLarge(_))
            ),
            _ => false,
        }
    }

    /// `helloRefused`: a reject or another version.
    pub fn refused(&self) -> bool {
        matches!(
            self,
            Self::Reply(HandshakeError::Rejected(_) | HandshakeError::ProtocolVersion(_))
        )
    }
}

/// The won race: the control stream and what the server granted.
#[derive(Debug)]
pub struct Opened {
    /// The stream the welcome came back on: the control stream from now on.
    pub stream: Stream,
    /// The welcome.
    pub welcome: Welcome,
}

/// Runs the race on `session` for `device_id`; `stop` ends it. With a `pin`,
/// only the holder of that key is taken for the server.
///
/// # Errors
/// [`HelloError`] (Go wraps it as `handshake client: …`).
pub async fn open_control_stream(
    session: &Session,
    device_id: &str,
    pin: Option<ServerKey>,
    timeout: Duration,
    stop: &CancellationToken,
) -> Result<Opened, HelloError> {
    let first = tokio::select! {
        () = stop.cancelled() => return Err(HelloError::Cancelled),
        r = tokio::time::timeout(timeout, session.open_stream()) => match r {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(HelloError::Open(e.to_string())),
            Err(_) => return Err(HelloError::Open("timeout".to_owned())),
        },
    };
    let deadline = Instant::now() + timeout;
    let device: Arc<str> = Arc::from(device_id);
    let mut race = Race {
        session,
        device,
        pin,
        deadline,
        set: JoinSet::new(),
        streams: 0,
        pending: 0,
        reason: HelloError::Timeout,
    };
    race.start(first);
    let mut resend = tokio::time::interval_at(
        Instant::now() + HELLO_RESEND_INTERVAL,
        HELLO_RESEND_INTERVAL,
    );
    // A Go Ticker drops the ticks a slow receiver missed.
    resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = stop.cancelled() => {
                race.set.abort_all();
                return Err(HelloError::Cancelled);
            }
            _ = resend.tick() => {
                if !race.resend().await && race.pending == 0 {
                    return Err(race.reason);
                }
            }
            Some(joined) = race.set.join_next() => {
                race.pending -= 1;
                let Ok((stream, result)) = joined else { continue };
                match result {
                    Ok(welcome) => {
                        race.set.abort_all();
                        return Ok(Opened { stream, welcome });
                    }
                    Err(e) => {
                        drop(stream);
                        if stop.is_cancelled() {
                            race.set.abort_all();
                            return Err(HelloError::Cancelled);
                        }
                        let go_on = if race.pin.is_some() {
                            race.pending > 0 || race.may_resend()
                        } else {
                            !e.answered() && (race.pending > 0 || race.resend().await)
                        };
                        race.note(e);
                        if go_on {
                            continue;
                        }
                        race.set.abort_all();
                        return Err(race.reason);
                    }
                }
            }
        }
    }
}

struct Race<'a> {
    session: &'a Session,
    device: Arc<str>,
    pin: Option<ServerKey>,
    deadline: Instant,
    set: JoinSet<(Stream, Result<Welcome, HelloError>)>,
    streams: u32,
    pending: u32,
    /// What the race ends with if nobody wins it.
    reason: HelloError,
}

impl Race<'_> {
    fn start(&mut self, stream: Stream) {
        self.streams += 1;
        self.pending += 1;
        self.set.spawn(hello_on(
            stream,
            self.device.clone(),
            self.pin,
            self.deadline,
        ));
    }

    /// Keeps what says most about a race nobody wins: that a server did not
    /// prove itself, then that one refused, then how the last stream ended.
    fn note(&mut self, e: HelloError) {
        let unproven = |e: &HelloError| matches!(e, HelloError::Reply(HandshakeError::Unproven(_)));
        let kept =
            unproven(&self.reason) || self.pin.is_some() && self.reason.refused() && !unproven(&e);
        if !kept {
            self.reason = e;
        }
    }

    /// Whether the cap, the deadline and the session allow another hello: one
    /// that would time out within half an interval is not worth sending.
    fn may_resend(&self) -> bool {
        let left = self.deadline.saturating_duration_since(Instant::now());
        self.streams < MAX_HELLO_ATTEMPTS
            && left > HELLO_RESEND_INTERVAL / 2
            && !self.session.is_closed()
    }

    /// Another hello, if it may go.
    async fn resend(&mut self) -> bool {
        if !self.may_resend() {
            return false;
        }
        match self.session.open_stream().await {
            Ok(stream) => {
                self.start(stream);
                true
            }
            Err(e) => {
                crate::debug!("handshake: resend hello: open control stream: {e}");
                false
            }
        }
    }
}

/// One hello and its reply (`handshake.Client`), under the race's deadline.
async fn hello_on(
    mut stream: Stream,
    device: Arc<str>,
    pin: Option<ServerKey>,
    deadline: Instant,
) -> (Stream, Result<Welcome, HelloError>) {
    // Why the last reply to this hello was passed over.
    let mut passed = None;
    let exchange = async {
        let offer = Offer::new(&device, pin).map_err(HelloError::Reply)?;
        let mut out = Vec::with_capacity(256);
        offer
            .encode(&mut out)
            .map_err(|e| HelloError::Send(io::Error::new(io::ErrorKind::InvalidInput, e)))?;
        stream.write_all(&out).await.map_err(HelloError::Send)?;
        let mut buf = Vec::new();
        loop {
            read_frame(&mut stream, MAX_MESSAGE_SIZE, &mut buf)
                .await
                .map_err(|e| HelloError::Reply(HandshakeError::Read(e)))?;
            match offer.read(&buf) {
                Ok(Reply::NotOurs) => {}
                Ok(Reply::PassedOver(why)) => passed = Some(why),
                Ok(Reply::Welcome(w)) => return Ok(w),
                Err(e) => return Err(HelloError::Reply(e)),
            }
        }
    };
    let mut result = tokio::time::timeout_at(deadline, exchange)
        .await
        .unwrap_or(Err(HelloError::Timeout));
    if result.is_err() {
        if let Some(why) = passed {
            result = Err(HelloError::Reply(why));
        }
    }
    (stream, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_and_refusals_are_gos() {
        let rejected = HelloError::Reply(HandshakeError::Rejected("no".into()));
        assert!(rejected.answered() && rejected.refused());
        let version = HelloError::Reply(HandshakeError::ProtocolVersion(2));
        assert!(version.answered() && version.refused());
        let mismatch = HelloError::Reply(HandshakeError::ChallengeMismatch);
        assert!(mismatch.answered() && !mismatch.refused());
        assert!(!HelloError::Timeout.answered());
        assert!(!HelloError::Reply(HandshakeError::Read(ReadError::EofHeader)).answered());
    }
}

#[cfg(test)]
mod race_tests {
    use super::*;

    const DEVICE: &str = "device-1";

    /// What a server does with a hello's stream once it has answered.
    #[derive(Clone, Copy, PartialEq)]
    enum After {
        /// Holds it open.
        Hold,
        /// Ends it, as a server that has refused does.
        Close,
        /// Is gone, with the whole session.
        Leave,
    }

    /// A server that answers each hello with what `answers` makes of its
    /// challenge, one frame after another on the hello's stream.
    fn server(
        io: tokio::io::DuplexStream,
        after: After,
        answers: impl Fn(&str) -> Vec<String> + Send + Sync + 'static,
    ) {
        let config = olc_smux::Config::client_data(crate::sizes::host_class(), 12_288, false);
        let (server, driver) = Session::server(io, config).unwrap();
        tokio::spawn(async move {
            let _ = driver.await;
        });
        tokio::spawn(async move {
            while let Ok(mut stream) = server.accept_stream().await {
                let mut hello = Vec::new();
                if read_frame(&mut stream, MAX_MESSAGE_SIZE, &mut hello)
                    .await
                    .is_err()
                {
                    continue;
                }
                let hello: serde_json::Value = serde_json::from_slice(&hello).unwrap();
                let challenge = hello["challenge"].as_str().unwrap();
                for body in answers(challenge) {
                    let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
                    frame.extend_from_slice(body.as_bytes());
                    stream.write_all(&frame).await.unwrap();
                }
                match after {
                    After::Hold => std::mem::forget(stream),
                    After::Close => drop(stream),
                    After::Leave => {
                        // The answer first.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let _ = server.close();
                        return;
                    }
                }
            }
        });
    }

    async fn race(
        pin: Option<ServerKey>,
        answers: impl Fn(&str) -> Vec<String> + Send + Sync + 'static,
    ) -> Result<Opened, HelloError> {
        race_with(pin, After::Hold, answers).await
    }

    async fn race_with(
        pin: Option<ServerKey>,
        after: After,
        answers: impl Fn(&str) -> Vec<String> + Send + Sync + 'static,
    ) -> Result<Opened, HelloError> {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        server(theirs, after, answers);
        let config = olc_smux::Config::client_data(crate::sizes::host_class(), 12_288, false);
        let (session, driver) = Session::client(ours, config).unwrap();
        tokio::spawn(async move {
            let _ = driver.await;
        });
        let stop = CancellationToken::new();
        open_control_stream(&session, DEVICE, pin, DEFAULT_TIMEOUT, &stop).await
    }

    fn unproven_welcome(challenge: &str) -> String {
        format!(
            r#"{{"version":3,"type":"SERVER_WELCOME","session_id":"s","challenge":"{challenge}"}}"#
        )
    }

    fn reject(challenge: &str) -> String {
        format!(
            r#"{{"version":3,"type":"SERVER_REJECT","reason":"go away","challenge":"{challenge}"}}"#
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_pinned_client_waits_past_what_proves_nothing_and_says_so() {
        let pin = ServerKey::from_hex(&"17".repeat(32));
        assert!(pin.is_some());
        let err = race(pin, |c| vec![reject(c), unproven_welcome(c)])
            .await
            .unwrap_err();
        assert!(
            matches!(err, HelloError::Reply(HandshakeError::Unproven(_))),
            "{err}"
        );
        assert!(!err.refused());
        // A rejection alone is still what is said, once nothing better came.
        let err = race(pin, |c| vec![reject(c)]).await.unwrap_err();
        assert!(err.refused(), "{err}");
    }

    /// To a client that knows its server's key an answer that proves nothing
    /// is no answer, whatever it says and however its stream ends: hellos go
    /// on at their interval to the end.
    #[tokio::test(start_paused = true)]
    async fn a_pinned_client_is_turned_away_by_nobody_else() {
        type Answer = fn(&str) -> Vec<String>;
        let answers: [(&str, Answer, bool); 6] = [
            ("a rejection", |c| vec![reject(c)], true),
            (
                "another version",
                |c| vec![unproven_welcome(c).replace(":3,", ":4,")],
                true,
            ),
            (
                "a hello",
                |c| vec![unproven_welcome(c).replace("SERVER_WELCOME", "CLIENT_HELLO")],
                false,
            ),
            (
                "a field of another type",
                |c| vec![unproven_welcome(c).replace("\"s\"", "7")],
                false,
            ),
            ("no message", |_| vec!["{\"ve".to_owned()], false),
            ("silence", |_| vec![], false),
        ];
        let pin = ServerKey::from_hex(&"17".repeat(32));
        for (name, answer, refused) in answers {
            let hellos = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let seen = hellos.clone();
            let started = Instant::now();
            let err = race_with(pin, After::Close, move |c| {
                seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                answer(c)
            })
            .await
            .unwrap_err();
            assert_eq!(err.refused(), refused, "{name}: {err}");
            assert_eq!(
                hellos.load(std::sync::atomic::Ordering::Relaxed),
                7,
                "{name}"
            );
            let took = started.elapsed();
            assert!(took >= HELLO_RESEND_INTERVAL * 6, "{name}: {took:?}");
        }
    }

    /// A session that is gone ends the wait there and then.
    #[tokio::test(start_paused = true)]
    async fn a_pinned_client_does_not_wait_on_a_session_that_is_gone() {
        let pin = ServerKey::from_hex(&"17".repeat(32));
        let started = Instant::now();
        let err = race_with(pin, After::Leave, |c| vec![reject(c)])
            .await
            .unwrap_err();
        assert!(err.refused(), "{err}");
        assert!(started.elapsed() <= HELLO_RESEND_INTERVAL);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unpinned_client_takes_the_first_answer() {
        let opened = race(None, |c| vec![unproven_welcome(c)]).await.unwrap();
        assert_eq!(opened.welcome.session_id, "s");
        assert!(opened.welcome.share.is_none());
        let err = race(None, |c| vec![reject(c)]).await.unwrap_err();
        assert!(err.refused(), "{err}");
    }
}
