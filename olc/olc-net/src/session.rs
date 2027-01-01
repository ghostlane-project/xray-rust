// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The HTTP connections of one sign-in: a request takes the connection the
//! one before it left to the same host, so that only the first of them pays
//! the name's lookup, the TCP dial and the TLS handshake. A [`Session`] lives
//! as long as the sign-in that made it and closes everything when its last
//! handle is dropped; two sign-ins share nothing.
//!
//! - One idle connection is kept for a (scheme, host, port), [`IDLE_MAX`] in
//!   all. An HTTP/1.1 connection is kept only when the response was read to its
//!   exact end, nothing came after it and neither side said `close`
//!   ([`crate::http`]). An HTTP/2 connection takes the next request, and the
//!   ones beside it.
//! - A kept connection is looked at, without waiting, before each use: one
//!   that ended or brought bytes nobody asked for is replaced.
//! - One that turns out dead all the same (the write fails, or it ends before
//!   the first byte of an answer) is replaced and the request is sent once
//!   more, as Go's transport does for a connection the server closed while it
//!   was idle. A request marked [`Options::once`] is never sent a second
//!   time.
//! - The address a name had at its first lookup is used again.
//!
//! One debug line a request: the step, the whole time, and how much of it was
//! the lookup, the dial and the TLS. Never a URL.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::agent::Agent;
use crate::fetch::{self, H2Send};
use crate::http::{self, HttpError, HttpRequest, HttpResponse};
use crate::net::{self, Known, Lookup, Route, Scope};
use crate::stream::{self, BoxStream, Offer, Target};

/// The most idle connections a session keeps.
pub const IDLE_MAX: usize = 4;

/// When a connection last gave a byte.
pub type Heard = Arc<Mutex<Instant>>;

/// The names a session has looked up, and what they had.
type Addresses = Arc<Mutex<Vec<(String, Vec<IpAddr>)>>>;

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How long the parts of a request's dial took.
#[derive(Debug, Clone, Copy, Default)]
struct Times {
    lookup: Duration,
    whole: Duration,
    tls: Duration,
}

tokio::task_local! {
    static TIMES: Arc<Mutex<Times>>;
}

/// Counts a handshake's time for the request that dials it.
pub(crate) fn note_tls(took: Duration) {
    let _ = TIMES.try_with(|t| held(t).tls += took);
}

fn words(step: &str, took: Duration, times: Times) -> String {
    let dial = times.whole.saturating_sub(times.lookup + times.tls);
    format!(
        "http: {step}: {} ms (lookup {}, dial {}, tls {})",
        took.as_millis(),
        times.lookup.as_millis(),
        dial.as_millis(),
        times.tls.as_millis()
    )
}

fn line(step: &str, began: Instant, times: Times) {
    crate::debug!("{}", words(step, began.elapsed(), times));
}

/// A stream that says when it last brought something.
struct Marking {
    inner: BoxStream,
    heard: Heard,
}

impl AsyncRead for Marking {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let out = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            *held(&self.heard) = Instant::now();
        }
        out
    }
}

impl AsyncWrite for Marking {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A task that ends when its handle goes.
struct Task<T>(JoinHandle<T>);

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// An HTTP/2 connection and the task that drives it.
struct H2 {
    send: H2Send,
    driver: Task<()>,
}

enum Wire {
    H1(Box<Marking>),
    H2(Arc<H2>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Key {
    tls: bool,
    host: String,
    port: u16,
}

impl Key {
    fn of(t: &Target) -> Self {
        Self {
            tls: t.tls,
            host: t.host.clone(),
            port: t.port,
        }
    }
}

/// A connection taken from a session, for one request ([`Session::send`]).
pub struct Conn {
    key: Key,
    wire: Wire,
    ip: Option<IpAddr>,
    heard: Heard,
    /// It was made before this request asked for it.
    reused: bool,
    step: &'static str,
    began: Instant,
    times: Times,
}

impl Conn {
    /// The address it was dialled at, when the dial told it.
    #[must_use]
    pub fn ip(&self) -> Option<IpAddr> {
        self.ip
    }

    /// When it last brought something.
    #[must_use]
    pub fn heard(&self) -> Heard {
        self.heard.clone()
    }

    /// Whether it was made before the request that holds it.
    #[must_use]
    pub fn reused(&self) -> bool {
        self.reused
    }

    /// Whether its TLS picked `h2`.
    #[must_use]
    pub fn h2(&self) -> bool {
        matches!(self.wire, Wire::H2(_))
    }

    /// Looks, without waiting, for an end or for bytes nobody asked for.
    async fn alive(&mut self) -> bool {
        // The reactor has its turn first: an end that has arrived is seen.
        tokio::task::yield_now().await;
        let mut cx = Context::from_waker(Waker::noop());
        match &mut self.wire {
            Wire::H1(stream) => {
                let mut byte = [0u8; 1];
                let mut buf = ReadBuf::new(&mut byte);
                Pin::new(stream).poll_read(&mut cx, &mut buf).is_pending()
            }
            Wire::H2(h2) => {
                !h2.driver.0.is_finished()
                    && !matches!(h2.send.clone().poll_ready(&mut cx), Poll::Ready(Err(_)))
            }
        }
    }

    /// Sends `req` and reads its response, with no bound of its own.
    async fn exchange(mut self, req: &HttpRequest<'_>) -> Outcome {
        *held(&self.heard) = Instant::now();
        match &mut self.wire {
            Wire::H1(stream) => {
                let done = http::exchange(stream, req).await;
                Outcome {
                    result: done.result,
                    dead: !done.answered,
                    keep: done.reusable.then_some(self),
                }
            }
            Wire::H2(h2) => {
                match fetch::exchange_h2(h2.send.clone(), req).await {
                    Ok(response) => Outcome {
                        result: Ok(response),
                        dead: false,
                        keep: Some(self),
                    },
                    Err(failed) => Outcome {
                        result: Err(failed.error),
                        dead: failed.dead,
                        // A stream's own failure leaves the connection.
                        keep: (!failed.dead).then_some(self),
                    },
                }
            }
        }
    }
}

struct Outcome {
    result: Result<HttpResponse, HttpError>,
    /// The connection ended before a byte of an answer.
    dead: bool,
    keep: Option<Conn>,
}

/// How a request is made.
#[derive(Clone, Copy)]
pub struct Options<'a> {
    /// The step's name, for the debug line: never a URL or a name.
    pub step: &'static str,
    /// The request must not reach the server twice: a join, a login that
    /// makes a guest.
    pub once: bool,
    /// The TCP dial is tried again ([`crate::retry::dial`]).
    pub retried: bool,
    /// The `User-Agent` put before the request's headers, by the protocol the
    /// connection speaks.
    pub agent: Option<Agent<'a>>,
    /// The way to the host. With [`Route::answer`] a connection that gives no
    /// byte for that long is left, and the request goes to the next address.
    pub route: Route<'a>,
}

impl<'a> Options<'a> {
    /// A request of the step `step`: dialled once, harmless to send twice.
    #[must_use]
    pub fn new(step: &'static str) -> Self {
        Self {
            step,
            once: false,
            retried: false,
            agent: None,
            route: Route::default(),
        }
    }

    /// [`Options::once`].
    #[must_use]
    pub fn once(mut self) -> Self {
        self.once = true;
        self
    }

    /// [`Options::retried`].
    #[must_use]
    pub fn retried(mut self) -> Self {
        self.retried = true;
        self
    }

    /// [`Options::agent`].
    #[must_use]
    pub fn agent(mut self, agent: Agent<'a>) -> Self {
        self.agent = Some(agent);
        self
    }
}

#[derive(Default)]
struct Pool {
    idle: Vec<(Key, Idle)>,
    warming: Vec<(Key, Task<Option<Conn>>)>,
}

struct Idle {
    wire: Wire,
    ip: Option<IpAddr>,
    heard: Heard,
}

#[derive(Default)]
struct Shared {
    pool: Mutex<Pool>,
    addresses: Addresses,
}

/// The connections of one sign-in. Its clones are the same session; the
/// connections close when the last of them goes.
#[derive(Clone, Default)]
pub struct Session(Arc<Shared>);

impl std::fmt::Debug for Session {
    /// Its hosts name a room's space: none is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

/// `previous`, or the resolver ring, asked once for each name.
fn remembered(addresses: Addresses, previous: Option<Lookup>) -> Lookup {
    Arc::new(move |host: String| {
        let (addresses, previous) = (addresses.clone(), previous.clone());
        Box::pin(async move {
            let known = held(&addresses)
                .iter()
                .find(|(name, _)| *name == host)
                .map(|(_, a)| a.clone());
            if let Some(known) = known {
                return Ok(known);
            }
            let began = Instant::now();
            let found = match previous {
                Some(lookup) => lookup(host.clone()).await,
                None => crate::resolver::lookup(&host).await,
            };
            let _ = TIMES.try_with(|t| held(t).lookup += began.elapsed());
            let found = found?;
            if !found.is_empty() {
                held(&addresses).push((host, found.clone()));
            }
            Ok(found)
        })
    })
}

/// A new connection to `t`.
async fn dial(
    addresses: &Addresses,
    t: &Target,
    route: &Route<'_>,
    retried: bool,
    times: &Arc<Mutex<Times>>,
) -> io::Result<Conn> {
    let local = Mutex::new(None);
    let dialling = route.dialling.unwrap_or(&local);
    let route = Route {
        dialling: Some(dialling),
        ..*route
    };
    let outer = net::current_scope();
    let scope = Scope {
        protector: outer.protector,
        lookup: Some(remembered(addresses.clone(), outer.lookup)),
    };
    let began = Instant::now();
    let dialed = net::scoped(
        scope,
        TIMES.scope(
            times.clone(),
            stream::route_dial(t, Offer::Fetch, &route, retried),
        ),
    )
    .await;
    held(times).whole += began.elapsed();
    let dialed = match dialed {
        Ok(dialed) => dialed,
        Err(e) => {
            // The name is looked up anew the next time.
            held(addresses).retain(|(name, _)| *name != t.host);
            return Err(e);
        }
    };
    let ip = *held(dialling);
    let heard: Heard = Arc::new(Mutex::new(Instant::now()));
    let stream = Marking {
        inner: dialed.stream,
        heard: heard.clone(),
    };
    let wire = if dialed.h2 {
        let began = Instant::now();
        let (send, conn) = fetch::connect_h2(stream).await.map_err(|e| match e {
            HttpError::Io(e) => e,
            e => io::Error::other(e.to_string()),
        })?;
        held(times).whole += began.elapsed();
        let driver = Task(tokio::spawn(async move {
            let _ = conn.await;
        }));
        Wire::H2(Arc::new(H2 { send, driver }))
    } else {
        Wire::H1(Box::new(stream))
    };
    Ok(Conn {
        key: Key::of(t),
        wire,
        ip,
        heard,
        reused: false,
        step: "",
        began,
        times: Times::default(),
    })
}

impl Session {
    /// A session with no connection yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The idle connection to `key`, if there is one: an HTTP/2 one stays for
    /// the requests beside this one.
    fn take_idle(&self, key: &Key) -> Option<Conn> {
        let mut pool = held(&self.0.pool);
        let at = pool.idle.iter().position(|(k, _)| k == key)?;
        let shared = match &pool.idle[at].1.wire {
            Wire::H2(h2) => Some(h2.clone()),
            Wire::H1(_) => None,
        };
        let (wire, ip, heard) = match shared {
            Some(h2) => {
                let idle = &pool.idle[at].1;
                (Wire::H2(h2), idle.ip, idle.heard.clone())
            }
            None => {
                let (_, idle) = pool.idle.remove(at);
                (idle.wire, idle.ip, idle.heard)
            }
        };
        Some(Conn {
            key: key.clone(),
            wire,
            ip,
            heard,
            reused: true,
            step: "",
            began: Instant::now(),
            times: Times::default(),
        })
    }

    /// Takes `conn` out of what is kept.
    fn drop_kept(&self, key: &Key, h2: Option<&Arc<H2>>) {
        let Some(gone) = h2 else { return };
        held(&self.0.pool).idle.retain(|(k, idle)| {
            k != key || !matches!(&idle.wire, Wire::H2(c) if Arc::ptr_eq(c, gone))
        });
    }

    /// Keeps a connection that may take another request. One more for a host
    /// that has one is closed; past [`IDLE_MAX`] the oldest goes.
    fn keep(&self, conn: Conn) {
        let mut pool = held(&self.0.pool);
        if pool.idle.iter().any(|(k, _)| *k == conn.key) {
            return;
        }
        if pool.idle.len() >= IDLE_MAX {
            pool.idle.remove(0);
        }
        pool.idle.push((
            conn.key,
            Idle {
                wire: conn.wire,
                ip: conn.ip,
                heard: conn.heard,
            },
        ));
    }

    /// Keeps nothing of `t` any longer: its address went quiet.
    pub fn forget(&self, t: &Target) {
        let key = Key::of(t);
        held(&self.0.pool).idle.retain(|(k, _)| *k != key);
    }

    /// Whether requests to `t` can go side by side on the connection kept to
    /// it: an HTTP/2 one. On HTTP/1.1 each beside another dials its own.
    #[must_use]
    pub fn multiplexes(&self, t: &Target) -> bool {
        let key = Key::of(t);
        held(&self.0.pool)
            .idle
            .iter()
            .any(|(k, idle)| *k == key && matches!(idle.wire, Wire::H2(_)))
    }

    /// The kept or warmed connection to `t` if one is fit for use, else a new
    /// one.
    async fn obtain(
        &self,
        t: &Target,
        route: &Route<'_>,
        retried: bool,
        times: &Arc<Mutex<Times>>,
        fresh: bool,
        share: bool,
    ) -> io::Result<Conn> {
        let key = Key::of(t);
        loop {
            if fresh {
                break;
            }
            let mut conn = match self.take_idle(&key) {
                Some(conn) => conn,
                None => {
                    let warming = {
                        let mut pool = held(&self.0.pool);
                        let at = pool.warming.iter().position(|(k, _)| *k == key);
                        at.map(|at| pool.warming.remove(at).1)
                    };
                    let Some(mut warming) = warming else { break };
                    let began = Instant::now();
                    let warmed = (&mut warming.0).await;
                    held(times).whole += began.elapsed();
                    let Ok(Some(mut conn)) = warmed else { break };
                    conn.reused = true;
                    conn
                }
            };
            if conn.alive().await {
                if let (Some(told), Some(ip)) = (route.dialling, conn.ip) {
                    *held(told) = Some(ip);
                }
                // A warmed HTTP/2 connection takes what comes beside.
                if let (Wire::H2(h2), true) = (&conn.wire, share) {
                    self.keep(Conn {
                        key: conn.key.clone(),
                        wire: Wire::H2(h2.clone()),
                        ip: conn.ip,
                        heard: conn.heard.clone(),
                        reused: true,
                        step: "",
                        began: conn.began,
                        times: Times::default(),
                    });
                }
                return Ok(conn);
            }
            if let Wire::H2(h2) = &conn.wire {
                self.drop_kept(&key, Some(h2));
            }
        }
        let conn = dial(&self.0.addresses, t, route, retried, times).await?;
        if let (Wire::H2(h2), true) = (&conn.wire, share) {
            self.keep(Conn {
                key: conn.key.clone(),
                wire: Wire::H2(h2.clone()),
                ip: conn.ip,
                heard: conn.heard.clone(),
                reused: true,
                step: "",
                began: conn.began,
                times: Times::default(),
            });
        }
        Ok(conn)
    }

    /// A connection to `t` for a request of the caller's own making
    /// ([`Session::send`]): the kept one, or a new one with `fresh`. A new
    /// HTTP/2 one is kept for others once it has brought an answer.
    ///
    /// # Errors
    /// The dial's or the TLS's.
    pub async fn connect(
        &self,
        t: &Target,
        route: &Route<'_>,
        retried: bool,
        step: &'static str,
        fresh: bool,
    ) -> io::Result<Conn> {
        let began = Instant::now();
        let times = Arc::default();
        let mut conn = self.obtain(t, route, retried, &times, fresh, false).await?;
        conn.step = step;
        conn.began = began;
        conn.times = *held(&times);
        Ok(conn)
    }

    /// Sends `req` on `conn`, with no bound but the caller's, and keeps the
    /// connection when it may take another request. The second value says
    /// that a kept connection turned out dead before a byte of an answer:
    /// a request that may be sent twice is asked again.
    ///
    /// # Errors
    /// The exchange's.
    pub async fn send(
        &self,
        conn: Conn,
        req: &HttpRequest<'_>,
    ) -> (Result<HttpResponse, HttpError>, bool) {
        let (step, began, times, reused) = (conn.step, conn.began, conn.times, conn.reused);
        let shared = match &conn.wire {
            Wire::H2(h2) => Some(h2.clone()),
            Wire::H1(_) => None,
        };
        let key = conn.key.clone();
        let done = conn.exchange(req).await;
        if done.dead {
            self.drop_kept(&key, shared.as_ref());
        }
        if let Some(conn) = done.keep {
            self.keep(conn);
        }
        line(step, began, times);
        let dead = done.dead && reused && done.result.is_err();
        (done.result, dead)
    }

    /// Dials `t` beside what is going on, for a request that will need it.
    pub fn warm(&self, t: &Target) {
        self.warm_route(t, None, None);
    }

    /// [`Session::warm`] along what is known of the host's addresses, with
    /// the handshake bounded ([`Route::handshake`]).
    pub fn warm_route(&self, t: &Target, known: Option<Arc<Known>>, handshake: Option<Duration>) {
        let key = Key::of(t);
        let mut pool = held(&self.0.pool);
        if pool.idle.iter().any(|(k, _)| *k == key) || pool.warming.iter().any(|(k, _)| *k == key) {
            return;
        }
        let (addresses, t, scope) = (self.0.addresses.clone(), t.clone(), net::current_scope());
        let task = tokio::spawn(net::scoped(scope, async move {
            let route = Route {
                known: known.as_deref(),
                dialling: None,
                handshake,
                answer: None,
            };
            let times = Arc::default();
            dial(&addresses, &t, &route, true, &times).await.ok()
        }));
        pool.warming.push((key, Task(task)));
    }

    /// Sends `req` to `t` and reads one response, on a kept connection where
    /// there is one, the whole within `req.timeout`.
    ///
    /// # Errors
    /// The dial's and the TLS's (as [`HttpError::Io`]), or the exchange's.
    pub async fn fetch(
        &self,
        t: &Target,
        req: &HttpRequest<'_>,
        opts: Options<'_>,
    ) -> Result<HttpResponse, HttpError> {
        let began = Instant::now();
        let times: Arc<Mutex<Times>> = Arc::default();
        let call = self.attempts(t, req, &opts, &times);
        let got = match tokio::time::timeout(req.timeout, call).await {
            Ok(got) => got,
            Err(_) => Err(HttpError::Timeout),
        };
        let times = *held(&times);
        line(opts.step, began, times);
        got
    }

    async fn attempts(
        &self,
        t: &Target,
        req: &HttpRequest<'_>,
        opts: &Options<'_>,
        times: &Arc<Mutex<Times>>,
    ) -> Result<HttpResponse, HttpError> {
        let limit = opts.route.answer;
        let local = Known::default();
        let known = opts.route.known.unwrap_or(&local);
        let name = stream::host_port(t);
        let mut again = false;
        let mut silent = 0;
        loop {
            let dialling = Mutex::new(None);
            let mut route = opts.route;
            if limit.is_some() {
                route.known = Some(known);
                route.dialling = Some(&dialling);
            }
            let conn = self
                .obtain(t, &route, opts.retried, times, again, true)
                .await?;
            let at = conn.ip;
            if limit.is_some() {
                if let (Some(told), Some(ip)) = (opts.route.dialling, at) {
                    *held(told) = Some(ip);
                }
            }
            let reused = conn.reused;
            let heard = conn.heard();
            let shared = match &conn.wire {
                Wire::H2(h2) => Some(h2.clone()),
                Wire::H1(_) => None,
            };
            let key = conn.key.clone();
            let mut headers: Vec<(&str, &str)> = Vec::with_capacity(req.headers.len() + 1);
            let agent = opts.agent.map_or("", |a| a.on(conn.h2()));
            if !agent.is_empty() {
                headers.push(("User-Agent", agent));
            }
            headers.extend_from_slice(req.headers);
            let sent = HttpRequest {
                headers: &headers,
                ..req.clone()
            };
            let exchange = conn.exchange(&sent);
            let Some(done) = heard_within(exchange, &heard, limit).await else {
                self.drop_kept(&key, shared.as_ref());
                if let Some(ip) = at {
                    crate::debug!("http: a request's address went silent: another address");
                    known.stalled(&name, ip);
                }
                silent += 1;
                if silent >= stream::HANDSHAKES {
                    known.forget(&name);
                    return Err(HttpError::Timeout);
                }
                continue;
            };
            if done.dead {
                self.drop_kept(&key, shared.as_ref());
                if reused && !again && !opts.once && done.result.is_err() {
                    again = true;
                    continue;
                }
            }
            if let Some(conn) = done.keep {
                self.keep(conn);
            }
            return done.result;
        }
    }
}

/// `exchange`, given up when its connection is quiet for `limit`.
async fn heard_within<T>(
    exchange: impl Future<Output = T>,
    heard: &Heard,
    limit: Option<Duration>,
) -> Option<T> {
    let Some(limit) = limit else {
        return Some(exchange.await);
    };
    let last = || *held(heard);
    tokio::pin!(exchange);
    // The exchange notes its start when it is first polled.
    *held(heard) = Instant::now();
    loop {
        tokio::select! {
            biased;
            got = &mut exchange => return Some(got),
            () = tokio::time::sleep_until(last() + limit) => {}
        }
        if last() + limit <= Instant::now() {
            return None;
        }
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
