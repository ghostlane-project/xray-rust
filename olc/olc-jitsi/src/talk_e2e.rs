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

use crate::join::tests::{fake_with, Fake, Opts};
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
    };
    let (e, r) = (reports.ended.clone(), reports.reconnected.clone());
    let session = Session::connect(SessionConfig {
        join: join_config(f),
        host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        relay_only: false,
        require_targeted_peer: false,
        on_data: Arc::new(|_| {}),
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

pub(crate) use crate::session_e2e::until;
