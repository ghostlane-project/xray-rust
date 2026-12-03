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
        host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        relay_only: false,
        require_targeted_peer: false,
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
    let pool: Pool = Arc::default();
    let p2 = pool.clone();
    let after: AfterJoin = Arc::new(move || {
        let j = jvb();
        let st = initiate(&j.offer);
        p2.lock().unwrap().push(Some(j));
        vec![st]
    });
    let f = fake(Opts {
        after_join: Some(after),
        turn: false,
        ..Opts::default()
    })
    .await;
    (f, pool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{decode_raw, endpoint_message, parse_seq_frame, SeqFrame, SeqKind};
    use crate::session_e2e::{accept_of, serve_bridge, take_jvb, Side};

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
}
