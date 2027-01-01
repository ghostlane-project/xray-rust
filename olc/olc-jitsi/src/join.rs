// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Joining a room (`J/j.go:JoinMUC`, `J/internal/xmpp/conn.go:Dial`, and the
//! engine's `configjs.go`): config.js discovery with its attempts and
//! budget, the WebSocket to the XMPP domain, the login, the focus, the
//! services, the room; and once more on docker-jitsi-meet's defaults when the
//! server refused the guessed domain.
//!
//! | request   | needs of the one before              |
//! |-----------|--------------------------------------|
//! | config.js | nothing                              |
//! | WebSocket | config.js's domain and URL           |
//! | BOSH      | the WebSocket not dialling           |
//!
//! config.js and BOSH go over the join's connections
//! ([`olc_net::session`]); the WebSocket's is a connection of its own.
//!
//! When the WebSocket does not dial and config.js names a BOSH URL, the
//! login goes over BOSH ([`crate::xmpp::bosh`]), as the library's does
//! (`conn.go:164-171`).

use std::time::Duration;

use olc_net::http::HttpRequest;
use olc_net::session::{Options, Session};
use olc_net::stream::{parse_url, BoxStream};
use olc_net::ws::{self, Message};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::configjs::{
    browser_headers, library_domain, media_type, should_retry_with_fallback, whole_lines,
    JitsiConfig, StatusError, ATTEMPTS, ATTEMPT_TIMEOUT, BROWSER_USER_AGENT, BUDGET,
    FALLBACK_CONFIG, FALLBACK_XMPP_DOMAIN, GRACE, MAX_BODY, PAUSE,
};
use crate::ice::{convert_ice, IceServer, Service};
use crate::signal::{check_signal_url, Target};
use crate::withhold::Withhold;
use crate::xmpp::bosh;
use crate::xmpp::conn::{
    BoxFut, Conn, ConnConfig, ConnError, FocusInfo, Incoming, Rx, Tx, CLOSE_WAIT,
};

/// What ends a join before it is done: the session's closing flag. A join
/// that is stopped leaves nothing behind (a room it entered is left first).
pub type Stop = tokio::sync::watch::Receiver<bool>;

/// What a stopped join says; the session reads it as its own close.
pub const STOPPED: &str = "jitsi: session closed";

/// Resolves once `stop` is set; never when its sender is gone.
async fn wait_stopped(rx: &mut Stop) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// `f`, or `None` once `stop` is set (checked first, so a stop already set
/// runs nothing of `f`).
async fn until_stopped<T>(
    stop: &Option<Stop>,
    f: impl std::future::Future<Output = T>,
) -> Option<T> {
    let Some(rx) = stop else {
        return Some(f.await);
    };
    let mut rx = rx.clone();
    tokio::select! {
        biased;
        () = wait_stopped(&mut rx) => None,
        v = f => Some(v),
    }
}

/// The WebSocket's read limit (`SetReadLimit(1 << 20)`).
pub const WS_READ_LIMIT: usize = 1 << 20;
/// The WebSocket's handshake, the login's steps and the focus's wait each
/// get what is left of the join's budget; this is the handshake's own cap.
pub const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// The most of config.js held while it is read: more than the window the
/// library looks at, so a larger file is cut and not refused.
pub const FETCH_MAX: usize = 1 << 20;

/// The clock of discovery; tests shorten it (`configJSLimits`).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Before the second attempt, twice that before the third.
    pub pause: Duration,
    /// One attempt, request to end of body.
    pub attempt: Duration,
    /// The rest of the body once the domain is in (not used: see
    /// [`fetch_config`]).
    pub grace: Duration,
    /// Attempts and pauses together.
    pub budget: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            pause: PAUSE,
            attempt: ATTEMPT_TIMEOUT,
            grace: GRACE,
            budget: BUDGET,
        }
    }
}

/// One join's settings. `Debug` shows no host, room or signalling URL.
#[derive(Clone)]
pub struct JoinConfig {
    /// The web host.
    pub host: String,
    /// The room.
    pub room: String,
    /// The nick the presence carries.
    pub nick: String,
    /// The whole join's budget.
    pub budget: Duration,
    /// Where config.js is asked for, instead of `https://<host>`; for the
    /// tests' fakes (plan D13).
    pub config_base: Option<String>,
    /// The WebSocket's URL without the room, instead of the config's or
    /// `wss://<host>/xmpp-websocket`; for the tests' fakes.
    pub ws_url: Option<String>,
    /// The discovery's clock.
    pub limits: Limits,
    /// Offer permessage-deflate (as Go does).
    pub deflate: bool,
    /// The signalling WebSocket URL the credentials carry (Kontur Talk),
    /// without the room. When set no config.js is asked for: the config is
    /// the docker-jitsi-meet domains with this as the WebSocket and no BOSH
    /// (`signalConfig`), and the room is appended to it as to any WebSocket
    /// URL. [`JoinConfig::ws_url`] then replaces only the scheme, host and
    /// path, the query staying the signal's.
    pub signal: Option<String>,
    /// The XMPP layer writes none of its debug lines naming a JID or a
    /// stanza (Go turns the library's debug off for Talk): set for a signal
    /// session, whose every line and error is also cut of the room
    /// ([`crate::withhold::Withhold`]).
    pub quiet: bool,
}

impl std::fmt::Debug for JoinConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinConfig")
            .field(
                "signal",
                &if self.signal.is_some() { "set" } else { "none" },
            )
            .field("quiet", &self.quiet)
            .field("budget", &self.budget)
            .field("deflate", &self.deflate)
            .finish_non_exhaustive()
    }
}

impl JoinConfig {
    /// A join with Go's defaults.
    #[must_use]
    pub fn new(host: &str, room: &str, nick: &str, budget: Duration) -> Self {
        Self {
            host: host.to_owned(),
            room: room.to_owned(),
            nick: nick.to_owned(),
            budget,
            config_base: None,
            ws_url: None,
            limits: Limits::default(),
            deflate: true,
            signal: None,
            quiet: false,
        }
    }
}

/// What discovery found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    /// The domain the library took from the config.js it was handed; empty
    /// when discovery failed or the file named none.
    pub found: String,
    /// Why discovery failed; empty when it did not.
    pub failure: String,
}

/// A room joined.
pub struct Joined {
    /// The connection.
    pub conn: Conn,
    /// What the read loop hands the session.
    pub incoming: mpsc::Receiver<Incoming>,
    /// The ICE servers the focus advertised.
    pub ice: Vec<IceServer>,
    /// The focus's answer.
    pub focus: FocusInfo,
    /// How the XMPP domain was found.
    pub discovery: Discovery,
    /// The join fell back to docker-jitsi-meet's defaults.
    pub fell_back: bool,
}

impl std::fmt::Debug for Joined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Joined")
            .field("fell_back", &self.fell_back)
            .field("discovery", &self.discovery)
            .finish_non_exhaustive()
    }
}

/// A join that did not happen. The text is the engine's; it holds no room
/// name, and no stanza beyond what the server's own refusal quotes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct JoinError(pub String);

/// The WebSocket as a transport.
struct WsTx(ws::Writer<BoxStream>);
struct WsRx(ws::Reader<BoxStream>);

impl Tx for WsTx {
    fn send<'a>(&'a self, text: &'a str) -> BoxFut<'a, Result<(), ConnError>> {
        Box::pin(async move {
            self.0
                .send_text(text)
                .await
                .map_err(|e| ConnError::Transport(e.to_string()))
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async move { self.0.close().await })
    }
}

impl Rx for WsRx {
    fn recv(&mut self) -> BoxFut<'_, Result<String, ConnError>> {
        Box::pin(async move {
            match self.0.next().await {
                Ok(Message::Text(t)) => Ok(t),
                Ok(Message::Binary(b)) => Ok(String::from_utf8_lossy(&b).into_owned()),
                Err(e) => Err(ConnError::Transport(e.to_string())),
            }
        })
    }
}

/// Asks for config.js as the engine does: up to three times within the
/// budget, one and then two pauses apart, the first answer that declares a
/// domain by the library's rules wins, and an answer the same request would
/// get again ends it at once. Returns the body the library is handed (its
/// first 64 KiB, cut at a line end when the window is full) and its domain.
///
/// Not ported: the grace for a body that stalls after the domain (the HTTP
/// client here returns a body whole or not at all, so such a stall costs the
/// attempt's timeout).
///
/// # Errors
/// Why the last attempt failed, in Go's words.
pub async fn fetch_config(
    http: &Session,
    base: &str,
    host: &str,
    limits: Limits,
) -> Result<(String, String), String> {
    let deadline = Instant::now() + limits.budget;
    let url = format!("{base}/config.js");
    let target = parse_url(&url).map_err(|e| format!("get config.js: {e}"))?;
    let mut attempt = 1u32;
    loop {
        let err = match try_once(
            http,
            &target,
            host,
            limits
                .attempt
                .min(deadline.saturating_duration_since(Instant::now())),
        )
        .await
        {
            Ok(ok) => return Ok(ok),
            Err(e) => e,
        };
        olc_net::debug!(
            "jitsi: config.js attempt {attempt}/{ATTEMPTS}: {}",
            err.text
        );
        if attempt == ATTEMPTS || Instant::now() >= deadline || err.is_final {
            return Err(err.text);
        }
        let wait = limits.pause * attempt;
        if Instant::now() + wait >= deadline {
            tokio::time::sleep_until(deadline).await;
            return Err(format!(
                "wait for config.js retry: context deadline exceeded, after {}",
                err.text
            ));
        }
        tokio::time::sleep(wait).await;
        attempt += 1;
    }
}

struct AttemptError {
    text: String,
    is_final: bool,
}

async fn try_once(
    http: &Session,
    target: &olc_net::stream::Target,
    host: &str,
    timeout: Duration,
) -> Result<(String, String), AttemptError> {
    let scheme = if target.tls { "https" } else { "http" };
    let owned = browser_headers(scheme, &target.authority);
    let _ = host;
    let headers: Vec<(&str, &str)> = owned.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let req = HttpRequest {
        method: "GET",
        host: &target.authority,
        path: &target.path,
        headers: &headers,
        body: &[],
        max_body: FETCH_MAX,
        timeout,
    };
    let how = Options::new("jitsi config.js");
    let resp = http
        .fetch(target, &req, how)
        .await
        .map_err(|e| AttemptError {
            text: format!("get config.js: {e}"),
            is_final: false,
        })?;
    if resp.status != 200 {
        let e = StatusError {
            code: resp.status,
            media_type: media_type(resp.header("content-type")),
        };
        return Err(AttemptError {
            is_final: e.is_final(),
            text: e.to_string(),
        });
    }
    let mut body = resp.body.as_slice();
    let read = body.len();
    if body.len() > MAX_BODY {
        body = &body[..MAX_BODY];
    }
    let body = if body.len() == MAX_BODY {
        whole_lines(body)
    } else {
        body
    };
    let domain = library_domain(body);
    if domain.is_empty() {
        return Err(AttemptError {
            text: format!(
                "no hosts.domain in {} bytes of {}",
                read.min(MAX_BODY),
                media_type(resp.header("content-type"))
            ),
            is_final: false,
        });
    }
    Ok((String::from_utf8_lossy(body).into_owned(), domain))
}

/// The library's `Dial`, then the focus, the services and the room, all
/// within `cfg.budget` of the dial's start. A join that fails after the
/// login closes the connection it logged in on, whatever the failure.
async fn join_once(
    cfg: &JoinConfig,
    fallback: bool,
    stop: &Option<Stop>,
) -> (Result<Joined, JoinError>, Discovery) {
    let mut disc = Discovery::default();
    let http = Session::new();
    let jc = if let Some(signal) = &cfg.signal {
        // `signalConfig`: the service has no config.js, and hands out the
        // URL the library dials. Nothing is asked of the host.
        disc.found = FALLBACK_XMPP_DOMAIN.to_owned();
        let mut jc = JitsiConfig::from_body(&cfg.host, FALLBACK_CONFIG);
        jc.websocket.clone_from(signal);
        jc
    } else {
        let body = if fallback {
            FALLBACK_CONFIG.to_owned()
        } else {
            let base = cfg
                .config_base
                .clone()
                .unwrap_or_else(|| format!("https://{}", cfg.host));
            match until_stopped(stop, fetch_config(&http, &base, &cfg.host, cfg.limits)).await {
                None => return (Err(JoinError(STOPPED.into())), disc),
                Some(Ok((body, domain))) => {
                    disc.found = domain;
                    body
                }
                Some(Err(e)) => {
                    disc.failure = e;
                    String::new()
                }
            }
        };
        JitsiConfig::from_body(&cfg.host, &body)
    };
    let ws_url = match (&cfg.signal, &cfg.ws_url) {
        (Some(signal), Some(u)) => with_room(&replace_origin(signal, u), &cfg.room),
        (None, Some(u)) => with_room(u, &cfg.room),
        (_, None) => jc.websocket_url(&cfg.host, &cfg.room),
    };
    let result = join_steps(cfg, &http, &jc, &ws_url, stop).await.map(
        |(conn, incoming, focus, services)| Joined {
            conn,
            incoming,
            ice: convert_ice(&services),
            focus,
            discovery: disc.clone(),
            fell_back: fallback,
        },
    );
    (result, disc)
}

/// `url` with the room appended by the library's rule.
fn with_room(url: &str, room: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}room={room}")
}

/// `signal` with the scheme, host and path of `seam` (a test's fake) and
/// its own query.
fn replace_origin(signal: &str, seam: &str) -> String {
    let base = seam.split('?').next().unwrap_or(seam);
    match signal.split_once('?') {
        Some((_, query)) => format!("{base}?{query}"),
        None => base.to_owned(),
    }
}

/// The connection of a join, what its read loop hands on, the focus's answer
/// and the services.
type Entered = (Conn, mpsc::Receiver<Incoming>, FocusInfo, Vec<Service>);

/// The dial and every step after it under one deadline, `cfg.budget` from
/// here, as Go's steps share one context: each gets what is left of it, so
/// the step that runs out of time fails as itself. A step that fails after
/// the login, the deadline among the failures, closes the connection
/// (`_ = conn.Close()`, `j.go:516,523,528`) before the failure is said.
async fn join_steps(
    cfg: &JoinConfig,
    http: &Session,
    jc: &JitsiConfig,
    ws_url: &str,
    stop: &Option<Stop>,
) -> Result<Entered, JoinError> {
    let deadline = Instant::now() + cfg.budget;
    // Stopped before the login: nothing is logged in, nothing to leave.
    let Some(login) = until_stopped(stop, dial_and_login(cfg, http, jc, ws_url, deadline)).await
    else {
        return Err(JoinError(STOPPED.into()));
    };
    let (conn, incoming) = login?;
    let close = |conn: Conn| async move {
        let _ = tokio::time::timeout(CLOSE_WAIT, conn.close()).await;
    };
    let prelude = until_stopped(stop, allocate(&conn, deadline)).await;
    let (focus, services) = match prelude {
        None => {
            close(conn).await;
            return Err(JoinError(STOPPED.into()));
        }
        Some(Err(e)) => {
            close(conn).await;
            return Err(e);
        }
        Some(Ok(done)) => done,
    };
    // The presence goes out in this step: a stop in it leaves the room
    // before it closes, or the server keeps the occupant.
    match until_stopped(stop, enter_muc(&conn, &cfg.nick, deadline)).await {
        None => {
            leave_and_close(conn, stop.clone()).await;
            Err(JoinError(STOPPED.into()))
        }
        Some(Err(e)) => {
            close(conn).await;
            Err(e)
        }
        Some(Ok(())) => Ok((conn, incoming, focus, services)),
    }
}

/// Leaves the room (its echo awaited for up to 5 s, unless `stop` ends the
/// wait: the leave is out by then) and closes the connection, as `Close`
/// does.
pub(crate) async fn leave_and_close(conn: Conn, stop: Option<Stop>) {
    let leave = crate::stanza::leave(&conn.room_jid());
    if stop.as_ref().is_some_and(|rx| *rx.borrow()) {
        // Stopped already: the leave goes out, its echo is not waited for.
        let _ = conn.send(&leave).await;
    } else if let Some(Err(_)) =
        until_stopped(&stop, conn.leave_muc_wait(Duration::from_secs(5))).await
    {
        let _ = conn.send(&leave).await;
    }
    let _ = tokio::time::timeout(CLOSE_WAIT, conn.close()).await;
}

/// What is left until `deadline`.
fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// `Dial`: the WebSocket and the login over it, or over BOSH when the
/// WebSocket did not dial and config.js names one (the library's order).
async fn dial_and_login(
    cfg: &JoinConfig,
    http: &Session,
    jc: &JitsiConfig,
    ws_url: &str,
    deadline: Instant,
) -> Result<(Conn, mpsc::Receiver<Incoming>), JoinError> {
    let cc = ConnConfig {
        host: cfg.host.clone(),
        room: cfg.room.clone(),
        xmpp_domain: jc.xmpp_domain.clone(),
        muc_domain: jc.muc_domain.clone(),
    };
    let login = match dial_ws(ws_url, &cfg.host, cfg.deflate, left(deadline)).await {
        Ok((tx, rx)) => Conn::login(std::sync::Arc::new(tx), rx, cc, left(deadline)).await,
        Err(e) if jc.bosh.is_empty() => {
            return Err(JoinError(format!(
                "xmpp dial: failed to WebSocket dial: {e}"
            )));
        }
        // The library's order: BOSH when the WebSocket did not dial and
        // config.js names one.
        Err(e) => {
            if !(cfg.quiet || cfg.signal.is_some()) {
                olc_net::debug!("jitsi: the WebSocket did not dial ({e}); BOSH instead");
            }
            login_bosh(http, &jc.bosh, cc, deadline).await
        }
    };
    login.map_err(|e| JoinError(format!("xmpp dial: {e}")))
}

/// One step of the join within the join's deadline. A step that ran out of
/// time fails as a context that did (`ctx.Err()`), whichever said so first,
/// its own wait or the deadline.
async fn within<T>(
    deadline: Instant,
    step: impl std::future::Future<Output = Result<T, ConnError>>,
) -> Result<T, ConnError> {
    match tokio::time::timeout_at(deadline, step).await {
        Ok(Err(ConnError::Timeout(_))) | Err(_) => Err(ConnError::JoinTimeout),
        Ok(done) => done,
    }
}

/// The focus and the services on a connection that is logged in
/// (`j.go:515-523`). On a failure the connection is the caller's to close.
async fn allocate(conn: &Conn, deadline: Instant) -> Result<(FocusInfo, Vec<Service>), JoinError> {
    let focus = within(deadline, conn.allocate_focus(left(deadline)))
        .await
        .map_err(|e| JoinError(format!("allocate focus: {e}")))?;
    let services = within(deadline, conn.discover_services(left(deadline)))
        .await
        .map_err(|e| JoinError(format!("discover services: {e}")))?;
    Ok((focus, services))
}

/// The room (`j.go:524-529`).
async fn enter_muc(conn: &Conn, nick: &str, deadline: Instant) -> Result<(), JoinError> {
    within(deadline, conn.join_muc(nick, left(deadline)))
        .await
        .map_err(|e| JoinError(format!("join muc: {e}")))
}

/// `dialBOSH`: the session at the URL config.js names, and the login over
/// it, both within what is left until `deadline`. A login that fails ends
/// the session it opened.
async fn login_bosh(
    http: &Session,
    url: &str,
    cc: ConnConfig,
    deadline: Instant,
) -> Result<(Conn, mpsc::Receiver<Incoming>), ConnError> {
    let post = bosh::Http::new(url, http.clone())
        .map_err(|e| ConnError::Transport(format!("bosh init: {e}")))?;
    let open = bosh::open(std::sync::Arc::new(post), &cc.xmpp_domain);
    let (tx, rx) = tokio::time::timeout_at(deadline, open)
        .await
        .map_err(|_| ConnError::JoinTimeout)??;
    let tx = std::sync::Arc::new(tx);
    match Conn::login(tx.clone(), rx, cc, left(deadline)).await {
        Ok(ok) => Ok(ok),
        Err(e) => {
            tx.close().await;
            Err(e)
        }
    }
}

/// The WebSocket, dialled and upgraded within `budget` and its own cap.
async fn dial_ws(
    url: &str,
    host: &str,
    deflate: bool,
    budget: Duration,
) -> Result<(WsTx, WsRx), String> {
    let wait = budget.min(WS_HANDSHAKE_TIMEOUT);
    let target = parse_url(url).map_err(|e| e.to_string())?;
    let origin = format!("https://{host}");
    let mut headers: Vec<(&str, &str)> = vec![
        ("User-Agent", BROWSER_USER_AGENT),
        ("Origin", &origin),
        ("Accept", "*/*"),
        ("Sec-Fetch-Dest", "empty"),
        ("Sec-Fetch-Mode", "websocket"),
        ("Sec-Fetch-Site", "same-origin"),
        ("Sec-WebSocket-Protocol", "xmpp"),
    ];
    if deflate {
        headers.push(("Sec-WebSocket-Extensions", "permessage-deflate"));
    }
    let fut = async {
        let stream = olc_net::stream::dial(&target)
            .await
            .map_err(|e| e.to_string())?;
        let req = ws::Request {
            host: &target.authority,
            path: &target.path,
            headers: &headers,
            read_limit: WS_READ_LIMIT,
            timeout: wait,
        };
        ws::handshake(stream, &req).await.map_err(|e| e.to_string())
    };
    let (r, w) = tokio::time::timeout(wait, fut)
        .await
        .map_err(|_| "i/o timeout".to_owned())??;
    Ok((WsTx(w), WsRx(r)))
}

/// Joins the room as the engine does (`joinMUC`): with discovery, and once
/// more on docker-jitsi-meet's defaults when the server refused the XMPP
/// domain the library guessed because config.js could not be read.
///
/// # Errors
/// The engine's text: `jitsi join muc: <cause>` and, when discovery failed,
/// ` (config.js unavailable: <why>)`.
pub async fn join_muc(cfg: &JoinConfig) -> Result<Joined, JoinError> {
    join_muc_until(cfg, None).await
}

/// [`join_muc`] that `stop` ends: a join stopped before its login ends at
/// once, one stopped after it closes the connection (leaving the room first
/// when its presence may be out). The error is [`STOPPED`].
///
/// # Errors
/// [`join_muc`]'s, or [`STOPPED`].
pub async fn join_muc_until(cfg: &JoinConfig, stop: Option<Stop>) -> Result<Joined, JoinError> {
    // Every text a signal session's join returns is cut of its space, room
    // and token, whatever the transport quoted.
    let w = Withhold::of(&Target::of(cfg));
    join_muc_inner(cfg, stop, &w)
        .await
        .map_err(|e| JoinError(w.text(&e.0)))
}

async fn join_muc_inner(
    cfg: &JoinConfig,
    stop: Option<Stop>,
    w: &Withhold,
) -> Result<Joined, JoinError> {
    if let Some(signal) = &cfg.signal {
        // The engine checks the URL where it takes it (`New`); a config
        // that did not come through it is refused here, before any dial.
        if let Err(e) = check_signal_url(signal) {
            return Err(JoinError(format!("jitsi join muc: {e}")));
        }
    }
    let (first, disc) = join_once(cfg, false, &stop).await;
    if first.as_ref().err().is_some_and(|e| e.0 == STOPPED) {
        return first;
    }
    let failed = !disc.failure.is_empty();
    let retry = should_retry_with_fallback(first.as_ref().err().map(|e| e.0.as_str()), failed);
    let result = if retry {
        olc_net::info!(
            "jitsi: server refused XMPP domain {}, config.js unavailable ({}); retrying with {FALLBACK_XMPP_DOMAIN}",
            w.space(&cfg.host),
            w.text(&disc.failure)
        );
        join_once(cfg, true, &stop).await.0
    } else {
        first
    };
    match result {
        Ok(mut j) => {
            j.discovery = disc;
            Ok(j)
        }
        Err(e) if e.0 == STOPPED => Err(e),
        Err(e) if failed => Err(JoinError(format!(
            "jitsi join muc: {e} (config.js unavailable: {})",
            disc.failure
        ))),
        Err(e) => Err(JoinError(format!("jitsi join muc: {e}"))),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::stanza;
    use crate::xmpp::bosh::{Post, REPLY_LIMIT};
    use crate::xmpp::testing::BoshServer;
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// What a config.js request is answered with: status, type, body.
    pub(crate) type Reply = (u16, &'static str, String);

    /// What a fake says after a client has joined the room.
    pub(crate) type AfterJoin = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

    /// What a fake does besides the script.
    #[derive(Clone)]
    pub(crate) struct Opts {
        /// A Jicofo that sends its offer once a client has joined.
        pub after_join: Option<AfterJoin>,
        /// The services answer names a TURN server.
        pub turn: bool,
        /// Accept permessage-deflate when it is offered.
        pub deflate: bool,
        /// The upgrade is answered 403: no WebSocket here.
        pub refuse_ws: bool,
        /// What serves `/http-bind`; without one it is not there.
        pub bosh: Option<BoshServer>,
        /// `/http-bind` answers every request with this status and body.
        pub bosh_status: Option<(u16, &'static str)>,
        /// From the connection of this index on, a stanza that holds these
        /// words is read and never answered: a focus that does not say, a
        /// room that does not echo.
        pub no_answer: Option<(usize, &'static str)>,
        /// From the connection of this index on, the answer to the room's
        /// join presence waits for the gate (`notify_one`), a MUC that is
        /// slow to say a client is in.
        pub hold_join: Option<(usize, Arc<tokio::sync::Notify>)>,
        /// The `<service/>` elements the services answer holds instead of
        /// the one `turn` asks for.
        pub services: Option<String>,
        /// The upgrades of these indexes (0 the first the fake sees, the end
        /// excluded) are answered 403 and no other: refused dials among the
        /// good ones.
        pub refuse_range: Option<(usize, usize)>,
        /// The reason phrase of a refused upgrade, which the client quotes
        /// in its error: a server that names the room in its refusal.
        pub refuse_reason: Option<String>,
    }

    impl Default for Opts {
        fn default() -> Self {
            Self {
                after_join: None,
                turn: true,
                deflate: false,
                refuse_ws: false,
                bosh: None,
                bosh_status: None,
                no_answer: None,
                hold_join: None,
                services: None,
                refuse_range: None,
                refuse_reason: None,
            }
        }
    }

    #[derive(Default)]
    pub(crate) struct Seen {
        /// The request heads of config.js, in order.
        pub config: Vec<String>,
        /// The upgrade heads.
        pub upgrades: Vec<String>,
        /// What the clients said on the sockets, per connection.
        pub said: Vec<Vec<String>>,
        /// Compressed frames the clients sent.
        pub compressed: usize,
        /// The request heads of `/http-bind`, in order.
        pub posts: Vec<String>,
        /// Whether the client's side of each socket has ended, per
        /// connection: nothing more can come on it.
        pub gone: Vec<bool>,
        /// Whether each connection's client is an occupant of the room: its
        /// join presence was read and no leave has been since. A closed
        /// socket is no leave (the server keeps a session it may resume).
        pub occupants: Vec<bool>,
    }

    pub(crate) struct Fake {
        pub addr: SocketAddr,
        pub seen: Arc<Mutex<Seen>>,
    }

    /// An HTTP and WebSocket server in one: `/config.js` answered from
    /// `script` (a 404 once it runs out; `ADDR` in a body is the fake's own
    /// address), `/xmpp-websocket` as a Prosody and Jicofo that serve the
    /// XMPP domain `serves`, and `/http-bind` when [`Opts::bosh`] serves it.
    pub(crate) async fn fake(script: Vec<Reply>, serves: &'static str) -> Fake {
        fake_with(script, serves, Opts::default()).await
    }

    pub(crate) async fn fake_with(script: Vec<Reply>, serves: &'static str, opts: Opts) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let script = Arc::new(Mutex::new(VecDeque::from(script)));
        let s2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(serve(
                    sock,
                    addr,
                    script.clone(),
                    s2.clone(),
                    serves,
                    opts.clone(),
                ));
            }
        });
        Fake { addr, seen }
    }

    async fn read_head(sock: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if sock.read_exact(&mut b).await.is_err() {
                break;
            }
            buf.push(b[0]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn serve(
        mut sock: TcpStream,
        addr: SocketAddr,
        script: Arc<Mutex<VecDeque<Reply>>>,
        seen: Arc<Mutex<Seen>>,
        serves: &'static str,
        opts: Opts,
    ) {
        let head = read_head(&mut sock).await;
        if head.starts_with("GET /config.js") {
            seen.lock().unwrap().config.push(head);
            let (status, ctype, body) = script.lock().unwrap().pop_front().unwrap_or((
                404,
                "text/html",
                "not found".into(),
            ));
            let body = body.replace("ADDR", &addr.to_string());
            let resp = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            return;
        }
        if head.starts_with("POST /http-bind") {
            let Some(bosh) = opts.bosh.clone() else {
                return;
            };
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; len];
            if sock.read_exact(&mut body).await.is_err() {
                return;
            }
            seen.lock().unwrap().posts.push(head);
            let body = String::from_utf8_lossy(&body).into_owned();
            let (status, answer) = match opts.bosh_status {
                Some((status, answer)) => (status, answer.to_owned()),
                None => match bosh.post(body, Duration::from_secs(3600)).await {
                    Ok(answer) => (200, answer),
                    Err(_) => return,
                },
            };
            let resp = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                answer.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(answer.as_bytes()).await;
            return;
        }
        if !head.starts_with("GET /xmpp-websocket") {
            return;
        }
        let nth = opts
            .refuse_range
            .is_some_and(|(from, to)| (from..to).contains(&seen.lock().unwrap().upgrades.len()));
        if opts.refuse_ws || nth {
            seen.lock().unwrap().upgrades.push(head);
            let reason = opts.refuse_reason.as_deref().unwrap_or("Forbidden");
            let resp =
                format!("HTTP/1.1 403 {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = sock.write_all(resp.as_bytes()).await;
            return;
        }
        let key = head
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap()
            .to_owned();
        let index = {
            let mut s = seen.lock().unwrap();
            s.upgrades.push(head.clone());
            s.said.push(Vec::new());
            s.gone.push(false);
            s.occupants.push(false);
            s.said.len() - 1
        };
        let accept = {
            use base64::Engine as _;
            use sha1::{Digest, Sha1};
            let mut h = Sha1::new();
            h.update(key.as_bytes());
            h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            base64::engine::general_purpose::STANDARD.encode(h.finalize())
        };
        let ext = if opts.deflate && head.contains("permessage-deflate") {
            "Sec-WebSocket-Extensions: permessage-deflate\r\n"
        } else {
            ""
        };
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{ext}\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        let opts = Opts {
            deflate: opts.deflate && head.contains("permessage-deflate"),
            ..opts
        };
        let mut ws = Wsc {
            sock,
            deflate: opts.deflate.then(|| {
                (
                    flate2::Compress::new(flate2::Compression::default(), false),
                    flate2::Decompress::new(false),
                )
            }),
            compressed_seen: false,
        };
        xmpp_server(&mut ws, &seen, index, serves, &opts).await;
        // Whatever ended the talk (a close frame among them), the client is
        // done with the connection when its side of the socket ends.
        let mut rest = [0u8; 256];
        while matches!(ws.sock.read(&mut rest).await, Ok(n) if n > 0) {}
        seen.lock().unwrap().gone[index] = true;
    }

    /// Waits, at most `within`, for the client's side of connection
    /// `index`'s socket to end.
    pub(crate) async fn gone(f: &Fake, index: usize, within: Duration) -> bool {
        let until = Instant::now() + within;
        loop {
            if f.seen.lock().unwrap().gone.get(index) == Some(&true) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A server-side WebSocket: frames in the clear, or permessage-deflate
    /// with context takeover when the client offered it and the fake took it.
    struct Wsc {
        sock: TcpStream,
        deflate: Option<(flate2::Compress, flate2::Decompress)>,
        compressed_seen: bool,
    }

    async fn say(ws: &mut Wsc, text: &str) {
        let mut payload = text.as_bytes().to_vec();
        let mut first = 0x81u8;
        if let Some((c, _)) = ws.deflate.as_mut() {
            let mut out = Vec::with_capacity(payload.len() + 64);
            c.compress_vec(&payload, &mut out, flate2::FlushCompress::Sync)
                .unwrap();
            assert!(out.ends_with(&[0, 0, 0xff, 0xff]));
            out.truncate(out.len() - 4);
            payload = out;
            first |= 0x40;
        }
        let mut f = vec![first];
        if payload.len() < 126 {
            f.push(payload.len() as u8);
        } else {
            f.push(126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        f.extend_from_slice(&payload);
        // A client that is gone is not the fake's failure.
        let _ = ws.sock.write_all(&f).await;
    }

    async fn hear(ws: &mut Wsc) -> Option<String> {
        let mut h = [0u8; 2];
        ws.sock.read_exact(&mut h).await.ok()?;
        let op = h[0] & 0x0f;
        let mut len = usize::from(h[1] & 0x7f);
        if len == 126 {
            let mut b = [0u8; 2];
            ws.sock.read_exact(&mut b).await.ok()?;
            len = usize::from(u16::from_be_bytes(b));
        }
        let mut mask = [0u8; 4];
        ws.sock.read_exact(&mut mask).await.ok()?;
        let mut p = vec![0u8; len];
        ws.sock.read_exact(&mut p).await.ok()?;
        for (i, x) in p.iter_mut().enumerate() {
            *x ^= mask[i & 3];
        }
        if op == 8 {
            return None;
        }
        if h[0] & 0x40 != 0 {
            let (_, d) = ws.deflate.as_mut().expect("RSV1 without the extension");
            p.extend_from_slice(&[0, 0, 0xff, 0xff]);
            let mut out = Vec::with_capacity(1 << 16);
            d.decompress_vec(&p, &mut out, flate2::FlushDecompress::Sync)
                .unwrap();
            p = out;
            ws.compressed_seen = true;
        }
        Some(String::from_utf8_lossy(&p).into_owned())
    }

    /// Prosody and Jicofo for one connection: the login, the focus, the
    /// services, the room's echo. A domain it does not serve is `host-unknown`.
    async fn xmpp_server(
        ws: &mut Wsc,
        seen: &Arc<Mutex<Seen>>,
        index: usize,
        serves: &'static str,
        opts: &Opts,
    ) {
        let record = |t: &str| seen.lock().unwrap().said[index].push(t.to_owned());
        let Some(open) = hear(ws).await else {
            return;
        };
        record(&open);
        if !open.contains(&format!("to=\"{serves}\"")) {
            say(ws, "<stream:error xmlns:stream='http://etherx.jabber.org/streams'><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/><text>This server does not serve that</text></stream:error>").await;
            return;
        }
        say(
            ws,
            "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' from='x' version='1.0'/>",
        )
        .await;
        say(ws, "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>ANONYMOUS</mechanism></mechanisms></stream:features>").await;
        while let Some(t) = hear(ws).await {
            if ws.compressed_seen {
                seen.lock().unwrap().compressed += 1;
                ws.compressed_seen = false;
            }
            record(&t);
            if t.starts_with("<presence ") {
                seen.lock().unwrap().occupants[index] = !t.contains("type=\"unavailable\"");
            }
            if opts
                .no_answer
                .is_some_and(|(from, words)| index >= from && t.contains(words))
            {
                continue;
            }
            if t.starts_with("<auth ") {
                say(ws, "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>").await;
            } else if t.starts_with("<open ") {
                say(
                    ws,
                    "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' from='x' version='1.0'/>",
                )
                .await;
                say(ws, "<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>").await;
            } else if t.contains("bind_1") {
                say(ws, &format!("<iq type='result' id='bind_1' xmlns='jabber:client'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>0123456789abcdef@{serves}/res</jid></bind></iq>")).await;
            } else if t.contains("sess_1") {
                say(ws, "<iq type='result' id='sess_1' xmlns='jabber:client'/>").await;
            } else if t.starts_with("<enable ") {
                say(ws, "<enabled xmlns='urn:xmpp:sm:3' id='1'/>").await;
            } else if t.contains("focus_1") {
                say(ws, "<iq id='focus_1' type='result' xmlns='jabber:client'><conference xmlns='http://jitsi.org/protocol/focus' ready='true'/></iq>").await;
            } else if t.contains("disco_1") {
                let turn = match (&opts.services, opts.turn) {
                    (Some(s), _) => s.as_str(),
                    (None, true) => "<service type='turn' host='turn.example' port='3478' transport='udp' username='u' password='p'/>",
                    (None, false) => "",
                };
                say(ws, &format!("<iq id='disco_1' type='result' xmlns='jabber:client'><services xmlns='urn:xmpp:extdisco:2'>{turn}<service type='stun' host='stun.example'/></services></iq>")).await;
            } else if t.starts_with("<presence ") {
                let to = t
                    .split("to=\"")
                    .nth(1)
                    .and_then(|r| r.split('"').next())
                    .unwrap_or("");
                if t.contains("type=\"unavailable\"") {
                    say(ws, &format!("<presence from='{to}' type='unavailable' xmlns='jabber:client'><x xmlns='http://jabber.org/protocol/muc#user'><status code='110'/></x></presence>")).await;
                    continue;
                }
                if let Some((from, gate)) = &opts.hold_join {
                    if index >= *from {
                        gate.notified().await;
                    }
                }
                say(ws, &format!("<presence from='{to}' xmlns='jabber:client'><x xmlns='http://jabber.org/protocol/muc#user'><status code='110'/></x></presence>")).await;
                if let Some(h) = &opts.after_join {
                    for stanza in h() {
                        say(ws, &stanza).await;
                    }
                }
            }
        }
    }

    const DOCKER: &str = "var config = {};\nconfig.hosts = {};\nconfig.hosts.domain = 'meet.jitsi';\nconfig.hosts.muc = 'muc.meet.jitsi';\n";

    fn quick(fake: &Fake, host: &str) -> JoinConfig {
        let mut c = JoinConfig::new(host, "secret-room", "olcrtc", Duration::from_secs(20));
        c.config_base = Some(format!("http://{}", fake.addr));
        c.ws_url = Some(format!("ws://{}/xmpp-websocket", fake.addr));
        c.limits = Limits {
            pause: Duration::from_millis(20),
            attempt: Duration::from_secs(5),
            grace: Duration::from_secs(1),
            budget: Duration::from_secs(10),
        };
        c
    }

    const TALK_ROOM: &str =
        "abcdefghijkl_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TALK_SIGNAL: &str =
        "wss://acme.ktalk.ru/jitsi/xmpp-websocket?sessionToken=tok-0123456789abcdef";

    /// A join as a Talk session has it: the signalling URL in the config, the
    /// fake standing in for its host.
    fn talk(fake: &Fake) -> JoinConfig {
        let mut c = quick(fake, "acme.ktalk.ru");
        c.room = TALK_ROOM.to_owned();
        c.signal = Some(TALK_SIGNAL.to_owned());
        c
    }

    #[tokio::test]
    async fn a_plain_session_still_asks_for_config_js() {
        let f = fake(
            vec![(200, "application/javascript", DOCKER.into())],
            "meet.jitsi",
        )
        .await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert_eq!(f.seen.lock().unwrap().config.len(), 1);
        assert_eq!(j.discovery.found, "meet.jitsi");
        let up = f.seen.lock().unwrap().upgrades[0].clone();
        assert!(
            up.starts_with("GET /xmpp-websocket?room=secret-room HTTP/1.1"),
            "{up}"
        );
    }

    #[tokio::test]
    async fn a_signal_session_asks_no_config_js() {
        let f = fake(Vec::new(), "meet.jitsi").await;
        let j = join_muc(&talk(&f)).await.unwrap();
        let s = f.seen.lock().unwrap();
        assert!(s.config.is_empty(), "config.js was asked: {:?}", s.config);
        assert!(
            s.said[0][0].contains("to=\"meet.jitsi\""),
            "{}",
            s.said[0][0]
        );
        drop(s);
        assert!(j.focus.ready);
        assert_eq!(j.discovery.failure, "");
        assert!(!j.fell_back);
    }

    #[tokio::test]
    async fn the_signal_url_is_dialed_with_the_room_appended() {
        let f = fake(Vec::new(), "meet.jitsi").await;
        join_muc(&talk(&f)).await.unwrap();
        let up = f.seen.lock().unwrap().upgrades[0].clone();
        let first = up.lines().next().unwrap();
        assert_eq!(
            first,
            format!(
                "GET /xmpp-websocket?sessionToken=tok-0123456789abcdef&room={TALK_ROOM} HTTP/1.1"
            )
        );
    }

    #[tokio::test]
    async fn a_refused_signal_url_dials_nothing() {
        let f = fake(Vec::new(), "meet.jitsi").await;
        let mut c = talk(&f);
        c.signal = Some("ws://acme.ktalk.ru/x?sessionToken=tok-0123456789abcdef".into());
        let e = join_muc(&c).await.unwrap_err();
        assert_eq!(e.0, "jitsi join muc: jitsi signalling URL refused");
        assert!(f.seen.lock().unwrap().upgrades.is_empty());
    }

    #[test]
    fn debug_hides_the_signal_the_host_and_the_room() {
        let c = JoinConfig {
            signal: Some(TALK_SIGNAL.into()),
            room: TALK_ROOM.into(),
            ..JoinConfig::new("acme.ktalk.ru", TALK_ROOM, "n", Duration::from_secs(1))
        };
        let shown = format!("{c:?}");
        for secret in ["acme", "abcdefghijkl", "tok-0123", "sessionToken"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    /// The upgrade's headers are the library's (`conn.go:148-162`), each
    /// once, for a plain and a signal session, with the extension line when
    /// deflate is on.
    #[tokio::test]
    async fn the_websocket_carries_the_librarys_headers() {
        for signal in [false, true] {
            for deflate in [false, true] {
                let f = fake(
                    vec![(200, "application/javascript", DOCKER.into())],
                    "meet.jitsi",
                )
                .await;
                let mut c = if signal {
                    talk(&f)
                } else {
                    quick(&f, "web.example")
                };
                c.deflate = deflate;
                join_muc(&c).await.unwrap();
                let up = f.seen.lock().unwrap().upgrades[0].clone();
                let lines: Vec<&str> = up.lines().skip(1).filter(|l| !l.is_empty()).collect();
                let mut names: Vec<String> = lines
                    .iter()
                    .map(|l| l.split(':').next().unwrap().to_ascii_lowercase())
                    .collect();
                names.sort();
                let mut want: Vec<&str> = vec![
                    "user-agent",
                    "origin",
                    "accept",
                    "accept-language",
                    "cache-control",
                    "pragma",
                    "sec-fetch-dest",
                    "sec-fetch-mode",
                    "sec-fetch-site",
                    "sec-websocket-protocol",
                    // The handshake's own.
                    "host",
                    "connection",
                    "upgrade",
                    "sec-websocket-key",
                    "sec-websocket-version",
                ];
                if deflate {
                    want.push("sec-websocket-extensions");
                }
                want.sort_unstable();
                assert_eq!(names, want, "signal {signal} deflate {deflate}:\n{up}");
                for (name, value) in [
                    ("Accept: ", "*/*"),
                    ("Accept-Language: ", "en-US,en;q=0.9"),
                    ("Cache-Control: ", "no-cache"),
                    ("Pragma: ", "no-cache"),
                    ("Sec-WebSocket-Protocol: ", "xmpp"),
                ] {
                    assert!(lines.contains(&format!("{name}{value}").as_str()), "{up}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_join_discovers_the_domain_dials_and_joins() {
        let f = fake(
            vec![(200, "application/javascript", DOCKER.into())],
            "meet.jitsi",
        )
        .await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert!(!j.fell_back);
        assert_eq!(
            j.discovery,
            Discovery {
                found: "meet.jitsi".into(),
                failure: String::new()
            }
        );
        assert_eq!(j.conn.nick(), "01234567");
        assert!(j.focus.ready);
        // The turn service is kept (with its credentials), the stun one too.
        assert_eq!(j.ice.len(), 2);
        assert_eq!(j.ice[0].urls, ["turn:turn.example:3478?transport=udp"]);
        // The room's disco goes out after the join returns.
        for _ in 0..100 {
            if f.seen.lock().unwrap().said[0].len() >= 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let s = f.seen.lock().unwrap();
        // What the client said, as transcript: Go's text for each step.
        let said = &s.said[0];
        assert_eq!(said[0], stanza::open("meet.jitsi"));
        assert_eq!(said[1], stanza::AUTH_ANONYMOUS);
        assert_eq!(said[2], stanza::open("meet.jitsi"));
        assert_eq!(said[3], stanza::BIND);
        assert_eq!(said[4], stanza::SESSION);
        assert_eq!(said[5], stanza::ENABLE_SM);
        assert_eq!(
            said[6],
            stanza::focus("meet.jitsi", "secret-room@muc.meet.jitsi", "01234567")
        );
        assert_eq!(said[7], stanza::extdisco("meet.jitsi"));
        assert_eq!(
            said[8],
            stanza::join_presence("secret-room@muc.meet.jitsi/01234567", "olcrtc", "01234567")
        );
        assert!(said[9].contains("disco#info"));
        // The headers of the config.js request and of the upgrade.
        let c = &s.config[0];
        assert!(c.contains("User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0\r\n"), "{c}");
        assert!(
            c.contains("Accept: */*\r\n") && c.contains("Accept-Language: en-US,en;q=0.9\r\n"),
            "{c}"
        );
        assert!(
            c.contains(&format!("Referer: http://{}/\r\n", f.addr)),
            "{c}"
        );
        let u = &s.upgrades[0];
        assert!(
            u.starts_with("GET /xmpp-websocket?room=secret-room HTTP/1.1\r\n"),
            "{u}"
        );
        for h in [
            "Origin: https://web.example\r\n",
            "Sec-WebSocket-Protocol: xmpp\r\n",
            "Sec-WebSocket-Extensions: permessage-deflate\r\n",
            "Sec-Fetch-Dest: empty\r\n",
            "Sec-Fetch-Mode: websocket\r\n",
            "Sec-Fetch-Site: same-origin\r\n",
            "Accept: */*\r\n",
            "Pragma: no-cache\r\n",
            "Cache-Control: no-cache\r\n",
            "Accept-Language: en-US,en;q=0.9\r\n",
        ] {
            assert!(u.contains(h), "{h} missing in {u}");
        }
    }

    /// J12's `F`: what the Go engine at the pin says to a room and asks of
    /// it, recorded by the Go fake (`jitsi/transcript.json`,
    /// `jitsi/handshake.json`), is what this client says and asks. The login
    /// and the room disco are byte for byte; the headers are Go's, less what
    /// the HTTP client of Go adds on its own (`Accept-Encoding`) and what
    /// the test's plain-text origin changes (the scheme of the `Referer`).
    #[tokio::test]
    async fn the_join_says_and_asks_what_go_says_and_asks() {
        let t = olc_interop::load("jitsi/transcript.json");
        let h = olc_interop::load("jitsi/handshake.json");
        let f = fake(
            vec![(200, "application/javascript", DOCKER.into())],
            "meet.jitsi",
        )
        .await;
        let _j = join_muc(&quick(&f, "web.example")).await.unwrap();
        for _ in 0..100 {
            if f.seen.lock().unwrap().said[0].len() >= 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let s = f.seen.lock().unwrap();
        let login = t["login"].as_array().unwrap();
        assert_eq!(login.len(), 10);
        assert_eq!(t["room"], "secret-room");
        assert_eq!(t["nick"], "01234567");
        assert_eq!(t["name"], "olcrtc");
        for (i, want) in login.iter().enumerate() {
            assert_eq!(s.said[0][i], want.as_str().unwrap(), "stanza {i}");
        }
        // The headers of a request: Go's, as sent, in name and value.
        let check = |what: &str, head: &str, want: &serde_json::Value, skip: &[&str]| {
            let lines: Vec<&str> = head.split("\r\n").collect();
            for (name, values) in want["header"].as_object().unwrap() {
                if skip.contains(&name.as_str()) {
                    continue;
                }
                for v in values.as_array().unwrap() {
                    let v = v
                        .as_str()
                        .unwrap()
                        .replace("https://HOST/", &format!("http://{}/", f.addr))
                        .replace("https://HOST", "https://web.example");
                    assert!(
                        lines.iter().any(|l| l.to_ascii_lowercase()
                            == format!(
                                "{}: {}",
                                name.to_ascii_lowercase(),
                                v.to_ascii_lowercase()
                            )),
                        "{what}: Go sends {name}: {v}, this client sends:\n{head}"
                    );
                }
            }
            assert!(
                head.starts_with(&format!("GET {} HTTP/1.1", want["path"].as_str().unwrap())),
                "{what}: {head}"
            );
        };
        check(
            "config.js",
            &s.config[0],
            &h["config_js"],
            &["Accept-Encoding"],
        );
        check(
            "upgrade",
            &s.upgrades[0],
            &h["upgrade"],
            &["Accept-Encoding", "Sec-Websocket-Extensions"],
        );
    }

    /// config.js as docker-jitsi-meet's, and a BOSH URL: the fake's own.
    const WITH_BOSH: &str = "var config = {};\nconfig.hosts = {};\nconfig.hosts.domain = 'meet.jitsi';\nconfig.hosts.muc = 'muc.meet.jitsi';\nconfig.bosh = 'http://ADDR/http-bind';\n";

    async fn bosh_fake(config: &str, opts: Opts) -> (Fake, BoshServer) {
        let bosh = BoshServer::new();
        let f = fake_with(
            vec![(200, "application/javascript", config.into())],
            "meet.jitsi",
            Opts {
                bosh: Some(bosh.clone()),
                ..opts
            },
        )
        .await;
        (f, bosh)
    }

    fn no_ws() -> Opts {
        Opts {
            refuse_ws: true,
            ..Opts::default()
        }
    }

    /// The library's order (`conn.go:148-171`): the WebSocket, and BOSH when
    /// that does not dial and config.js names one. The join's requests are
    /// the Go client's (`jitsi/bosh.json`), posted to the URL as config.js
    /// gives it (no room in it), with Go's Content-Type; the User-Agent is
    /// the one this client names on config.js and on the WebSocket, where Go
    /// leaves its HTTP library's own.
    #[tokio::test]
    async fn a_websocket_that_does_not_dial_falls_to_the_bosh_config_js_names() {
        let v = olc_interop::load("jitsi/bosh.json");
        let (f, bosh) = bosh_fake(WITH_BOSH, no_ws()).await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert_eq!(j.conn.nick(), "fedcba98");
        assert!(!j.fell_back);
        j.conn.leave_muc_wait(Duration::from_secs(5)).await.unwrap();
        j.conn.close().await;
        assert!(bosh.state().terminated);

        let poll = v["poll"].as_str().unwrap();
        let (bodies, consecutive) = bosh.normalised();
        assert!(consecutive, "the request ids go up by one");
        let ours: Vec<&str> = bodies
            .iter()
            .map(String::as_str)
            .filter(|b| {
                *b != poll
                    && !b.contains("type=\"unavailable\"")
                    && !b.contains("type=\"terminate\"")
            })
            .collect();
        let want: Vec<&str> = v["sequence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert_eq!(ours, want);
        assert!(bosh.state().max_open <= 2, "{}", bosh.state().max_open);

        let s = f.seen.lock().unwrap();
        assert_eq!(s.upgrades.len(), 1, "the WebSocket was tried, once");
        assert!(s.said.is_empty());
        assert_eq!(s.posts.len(), bodies.len());
        assert_eq!(v["path"], "/http-bind");
        assert_eq!(v["header"]["User-Agent"][0], "Go-http-client/1.1");
        let want_type = v["header"]["Content-Type"][0].as_str().unwrap();
        for head in &s.posts {
            let mut lines = head.trim_end().split("\r\n");
            assert_eq!(lines.next(), Some("POST /http-bind HTTP/1.1"), "{head}");
            let mut names: Vec<String> = Vec::new();
            for l in lines {
                let (n, said) = l.split_once(": ").unwrap();
                match n.to_ascii_lowercase().as_str() {
                    "content-type" => assert_eq!(said, want_type),
                    "user-agent" => assert_eq!(said, BROWSER_USER_AGENT),
                    "host" => assert_eq!(said, f.addr.to_string()),
                    _ => {}
                }
                names.push(n.to_ascii_lowercase());
            }
            names.sort();
            assert_eq!(
                names,
                ["content-length", "content-type", "host", "user-agent"],
                "{head}"
            );
        }
    }

    /// A join's HTTP calls, config.js and BOSH, keep their connections:
    /// no more than the held poll and the request beside it need.
    #[tokio::test]
    async fn a_sign_in_keeps_its_connections() {
        let rtt = Duration::from_millis(50);
        let (f, _bosh) = bosh_fake(WITH_BOSH, no_ws()).await;
        let upstream = format!("http://{}", f.addr);
        let front = olc_net::testfront::Front::start(&upstream, rtt).await;
        let mut cfg = quick(&f, "web.example");
        let ws = front.base.replacen("http", "ws", 1);
        cfg.config_base = Some(front.base.clone());
        cfg.ws_url = Some(format!("{ws}/xmpp-websocket"));
        let began = Instant::now();
        let j = join_muc(&cfg).await.unwrap();
        let trips = began.elapsed().as_millis() / rtt.as_millis();
        let (connections, requests) = (front.connections(), front.requests());
        eprintln!("jitsi sign-in over BOSH: {connections} connections, {requests} requests, {trips} round trips");
        j.conn.close().await;
        // One is the WebSocket that was refused.
        assert!(connections < requests / 2, "{connections} of {requests}");
    }

    /// Without a BOSH URL in config.js a refused WebSocket is the join's
    /// failure, in the words it had, and nothing is posted.
    #[tokio::test]
    async fn a_websocket_that_does_not_dial_and_no_bosh_named_fails_as_before() {
        let (f, bosh) = bosh_fake(DOCKER, no_ws()).await;
        let e = join_muc(&quick(&f, "web.example")).await.unwrap_err();
        assert!(
            e.0.starts_with("jitsi join muc: xmpp dial: failed to WebSocket dial: "),
            "{e}"
        );
        assert!(f.seen.lock().unwrap().posts.is_empty());
        assert!(bosh.state().bodies.is_empty());
    }

    /// A WebSocket that dials is taken, whatever config.js names.
    #[tokio::test]
    async fn a_websocket_that_dials_is_taken_and_bosh_is_left_alone() {
        let (f, bosh) = bosh_fake(WITH_BOSH, Opts::default()).await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert_eq!(j.conn.nick(), "01234567");
        let s = f.seen.lock().unwrap();
        assert_eq!(s.upgrades.len(), 1);
        assert!(s.said[0][0].starts_with("<open "));
        assert!(s.posts.is_empty());
        assert!(bosh.state().bodies.is_empty());
    }

    /// An answer is read up to a megabyte, the WebSocket's limit for a
    /// stanza, and one byte more is the request's failure.
    #[tokio::test]
    async fn a_bosh_answer_is_read_up_to_a_megabyte_and_no_further() {
        assert_eq!(REPLY_LIMIT, WS_READ_LIMIT);
        let session = |len: usize| {
            let head = "<body xmlns='http://jabber.org/protocol/httpbind' xmlns:stream='http://etherx.jabber.org/streams' sid='sid-0001' wait='60' pad='";
            let tail = "'><stream:features xmlns='jabber:client'><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>ANONYMOUS</mechanism></mechanisms></stream:features></body>";
            format!("{head}{}{tail}", "p".repeat(len - head.len() - tail.len()))
        };
        let (f, bosh) = bosh_fake(WITH_BOSH, no_ws()).await;
        bosh.state().create = Some(session(REPLY_LIMIT));
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        j.conn.close().await;

        let (f, bosh) = bosh_fake(WITH_BOSH, no_ws()).await;
        bosh.state().create = Some(session(REPLY_LIMIT + 1));
        let e = join_muc(&quick(&f, "web.example")).await.unwrap_err();
        assert_eq!(
            e.0,
            "jitsi join muc: xmpp dial: bosh init: response body too large"
        );
        assert_eq!(bosh.state().bodies.len(), 1, "nothing after the refusal");
    }

    /// An answer other than 200 is the request's failure in Go's words
    /// (`conn.go:1239-1241`).
    #[tokio::test]
    async fn a_bosh_answer_other_than_200_fails_in_go_s_words() {
        let (f, _bosh) = bosh_fake(
            WITH_BOSH,
            Opts {
                bosh_status: Some((404, "<body type='terminate' condition='item-not-found'/>")),
                ..no_ws()
            },
        )
        .await;
        let e = join_muc(&quick(&f, "web.example")).await.unwrap_err();
        assert_eq!(
            e.0,
            "jitsi join muc: xmpp dial: bosh init: bosh: HTTP 404: <body type='terminate' condition='item-not-found'/>"
        );
        assert_eq!(f.seen.lock().unwrap().posts.len(), 1);
    }

    /// A login that fails over BOSH ends the session it opened
    /// (`dialBOSH`: `_ = bt.Close()`), so nothing is left polling.
    #[tokio::test]
    async fn a_login_that_fails_over_bosh_ends_its_session() {
        let (f, bosh) = bosh_fake(WITH_BOSH, no_ws()).await;
        bosh.state().create = Some("<body xmlns='http://jabber.org/protocol/httpbind' sid='sid-0001' wait='60'><stream:features xmlns='jabber:client'><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features></body>".into());
        let e = join_muc(&quick(&f, "web.example")).await.unwrap_err();
        assert_eq!(
            e.0,
            "jitsi join muc: xmpp dial: server does not advertise anonymous XMPP login"
        );
        for _ in 0..200 {
            if bosh.state().terminated {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(bosh.state().terminated);
        let n = bosh.state().bodies.len();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(bosh.state().bodies.len(), n, "no poll after the terminate");
    }

    /// A join on a fake that reads a stanza holding `words` and never
    /// answers it, with `budget` for the dial and everything after it.
    async fn starved(words: &'static str, budget: Duration) -> (Fake, JoinError) {
        let f = fake_with(
            vec![(200, "application/javascript", DOCKER.into())],
            "meet.jitsi",
            Opts {
                no_answer: Some((0, words)),
                ..Opts::default()
            },
        )
        .await;
        let mut c = quick(&f, "web.example");
        c.budget = budget;
        let e = join_muc(&c).await.unwrap_err();
        (f, e)
    }

    /// The steps after the login, by what each says and what Go calls it:
    /// the focus, the services, the room's echo of the join.
    const STEPS: [(&str, &str); 3] = [
        ("focus_1", "allocate focus"),
        ("disco_1", "discover services"),
        ("<presence ", "join muc"),
    ];

    /// `j.go:515-529`: a step after the login that fails closes the
    /// connection (`_ = conn.Close()`), a deadline that passed among the
    /// failures. The server sees the socket end, and nothing was said on it
    /// after the request it did not answer: no join that ran out of time
    /// leaves a connection logged in and keeping itself alive.
    #[tokio::test]
    async fn a_join_that_runs_out_of_time_after_the_login_closes_its_connection() {
        let case = |(words, step): (&'static str, &'static str)| async move {
            let (f, e) = starved(words, Duration::from_millis(1500)).await;
            assert!(e.0.ends_with("context deadline exceeded"), "{step}: {e}");
            assert!(
                gone(&f, 0, Duration::from_secs(3)).await,
                "{step}: the connection is still open 3 s after its join gave up"
            );
            let s = f.seen.lock().unwrap();
            assert_eq!(s.upgrades.len(), 1, "{step}");
            let last = s.said[0].last().unwrap();
            assert!(last.contains(words), "{step}: said after it: {last}");
        };
        tokio::join!(case(STEPS[0]), case(STEPS[1]), case(STEPS[2]));
    }

    /// The steps share one deadline, as Go's share one context: the failure
    /// names the step that was waiting when it passed, in Go's words
    /// (`ctx.Err()` under `allocate focus:`, `discover services:` and
    /// `join muc:`), and the join does not outlast its budget.
    #[tokio::test]
    async fn a_step_that_runs_out_of_time_is_named_in_go_s_words() {
        let budget = Duration::from_millis(1500);
        let case = |(words, step): (&'static str, &'static str)| async move {
            let started = Instant::now();
            let (_f, e) = starved(words, budget).await;
            let took = started.elapsed();
            assert_eq!(
                e.0,
                format!("jitsi join muc: {step}: context deadline exceeded")
            );
            assert!(
                took >= budget && took < budget + Duration::from_secs(1),
                "{step}: {took:?}"
            );
        };
        tokio::join!(case(STEPS[0]), case(STEPS[1]), case(STEPS[2]));
    }

    /// A join whose future is dropped after the login (a caller that gave up
    /// on `Session::connect`, a rejoin the session's close aborted) closes
    /// the connection it had logged in on. Its budget is far away: it is the
    /// drop that ends it.
    #[tokio::test]
    async fn a_join_dropped_after_the_login_closes_its_connection() {
        let f = fake_with(
            vec![(200, "application/javascript", DOCKER.into())],
            "meet.jitsi",
            Opts {
                no_answer: Some((0, "focus_1")),
                ..Opts::default()
            },
        )
        .await;
        let c = quick(&f, "web.example");
        let join = tokio::spawn(async move { join_muc(&c).await.map(|_| ()) });
        let asked = || {
            let s = f.seen.lock().unwrap();
            s.said
                .first()
                .is_some_and(|v| v.iter().any(|t| t.contains("focus_1")))
        };
        for _ in 0..250 {
            if asked() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(asked(), "the join never asked for the focus");
        join.abort();
        assert!(join.await.unwrap_err().is_cancelled());
        assert!(
            gone(&f, 0, Duration::from_secs(3)).await,
            "the connection is still open 3 s after its join was dropped"
        );
    }

    /// The same over BOSH: a join that runs out of time after the login ends
    /// the session it opened (`terminate`), and nothing polls after that.
    /// The close is the join's own, as Go's is (`_ = conn.Close()` before
    /// the error is returned): the session is over by the time the failure
    /// is said, not some time after it.
    #[tokio::test]
    async fn a_join_over_bosh_that_runs_out_of_time_after_the_login_ends_its_session() {
        let (f, bosh) = bosh_fake(WITH_BOSH, no_ws()).await;
        bosh.state().unanswered = Some("focus_1");
        let mut c = quick(&f, "web.example");
        c.budget = Duration::from_millis(1500);
        let e = join_muc(&c).await.unwrap_err();
        assert!(
            bosh.state().terminated,
            "the join said its failure and had not ended its session"
        );
        let n = bosh.state().bodies.len();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(bosh.state().bodies.len(), n, "no poll after the terminate");
        assert_eq!(
            e.0,
            "jitsi join muc: allocate focus: context deadline exceeded"
        );
        assert!(bosh.state().said.iter().any(|t| t.contains("focus_1")));
    }

    /// PJ3 inside the join: the extension is offered, the fake takes it, and
    /// the login, the focus and the room go through it both ways.
    #[tokio::test]
    async fn a_join_over_permessage_deflate_goes_through() {
        let f = fake_with(
            vec![(200, "application/javascript", DOCKER.into())],
            "meet.jitsi",
            Opts {
                deflate: true,
                ..Opts::default()
            },
        )
        .await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert_eq!(j.conn.nick(), "01234567");
        for _ in 0..100 {
            if f.seen.lock().unwrap().said[0].len() >= 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let s = f.seen.lock().unwrap();
        assert!(s.upgrades[0].contains("Sec-WebSocket-Extensions: permessage-deflate\r\n"));
        // The focus request is over 128 bytes: it went compressed, and the
        // server read what Go's client writes.
        assert!(s.compressed >= 1, "{} compressed frames", s.compressed);
        assert_eq!(
            s.said[0][6],
            stanza::focus("meet.jitsi", "secret-room@muc.meet.jitsi", "01234567")
        );
        assert_eq!(s.said[0][0], stanza::open("meet.jitsi"));
    }

    #[tokio::test]
    async fn without_config_js_the_web_host_is_the_domain_and_the_text_says_why() {
        // 403 three times (not final): three attempts, then the web host.
        let f = fake(
            vec![
                (403, "text/html", "no".into()),
                (403, "text/html", "no".into()),
                (403, "text/html", "no".into()),
            ],
            "web.example",
        )
        .await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert_eq!(j.discovery.found, "");
        assert_eq!(j.discovery.failure, "HTTP 403 text/html");
        assert_eq!(f.seen.lock().unwrap().config.len(), 3);
        assert_eq!(j.conn.config().muc_domain, "conference.web.example");
    }

    #[tokio::test]
    async fn a_404_is_final_and_a_missing_domain_is_retried() {
        let f = fake(vec![(404, "text/html", "x".into())], "web.example").await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert_eq!(f.seen.lock().unwrap().config.len(), 1);
        assert_eq!(j.discovery.failure, "HTTP 404 text/html");
        let f = fake(
            vec![
                (200, "text/html", "<html>challenge</html>".into()),
                (200, "text/javascript", DOCKER.into()),
            ],
            "meet.jitsi",
        )
        .await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert_eq!(f.seen.lock().unwrap().config.len(), 2);
        assert_eq!(j.discovery.found, "meet.jitsi");
        let f = fake(
            vec![(200, "text/html", "<html>no domain</html>".into()); 3],
            "web.example",
        )
        .await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert_eq!(
            j.discovery.failure,
            "no hosts.domain in 22 bytes of text/html"
        );
    }

    #[tokio::test]
    async fn a_refused_guess_is_retried_on_the_docker_defaults() {
        // config.js unreadable (403 x3), the web host is refused as
        // host-unknown, the docker domain is served.
        let f = fake(vec![(403, "text/html", "no".into()); 3], "meet.jitsi").await;
        let j = join_muc(&quick(&f, "web.example")).await.unwrap();
        assert!(j.fell_back);
        assert_eq!(j.conn.config().xmpp_domain, "meet.jitsi");
        assert_eq!(j.conn.config().muc_domain, "muc.meet.jitsi");
        assert_eq!(f.seen.lock().unwrap().upgrades.len(), 2);
        // Good discovery and a refused domain: no second try, the text carries the cause.
        let f = fake(
            vec![(
                200,
                "text/javascript",
                "config.hosts.domain = 'wrong.example';\n".into(),
            )],
            "meet.jitsi",
        )
        .await;
        let e = join_muc(&quick(&f, "web.example")).await.unwrap_err();
        assert!(
            e.0.starts_with(
                "jitsi join muc: xmpp dial: initial features: server error: <stream:error"
            ),
            "{e}"
        );
        assert!(!e.0.contains("config.js unavailable"));
        assert_eq!(f.seen.lock().unwrap().upgrades.len(), 1);
        // Failed discovery and a refusal that is not host-unknown: no retry, and the reason is named.
        let f = fake(vec![(403, "text/html", "no".into()); 3], "never").await;
        let mut c = quick(&f, "web.example");
        c.ws_url = Some("ws://127.0.0.1:1/xmpp-websocket".into());
        let e = join_muc(&c).await.unwrap_err();
        assert!(
            e.0.starts_with("jitsi join muc: xmpp dial: failed to WebSocket dial: "),
            "{e}"
        );
        assert!(
            e.0.ends_with("(config.js unavailable: HTTP 403 text/html)"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn the_room_name_is_in_no_error_text_of_ours() {
        let f = fake(vec![], "x").await;
        let mut c = quick(&f, "web.example");
        c.ws_url = Some("ws://127.0.0.1:1/xmpp-websocket".into());
        let e = join_muc(&c).await.unwrap_err();
        assert!(!e.0.contains("secret-room"), "{e}");
    }

    /// The read limit and the bounds of discovery.
    #[test]
    fn the_constants() {
        assert_eq!(WS_READ_LIMIT, 1 << 20);
        let l = Limits::default();
        assert_eq!(
            (l.pause, l.attempt, l.grace, l.budget),
            (PAUSE, ATTEMPT_TIMEOUT, GRACE, BUDGET)
        );
    }
}
