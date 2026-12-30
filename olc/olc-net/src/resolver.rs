// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The resolver ring (`protect.Resolver`, protect/resolver.go): the names
//! the engine itself dials (a direct rule's target, a carrier's host) are
//! looked up on the configured DNS servers over protected sockets, and the
//! host's resolver answers when they give nothing.
//!
//! As in Go:
//!
//! - the list is what a platform hands over (commas, semicolons, spaces;
//!   [`split_dns_servers`]); each entry is normalised (`host` → `host:53`)
//!   and a public operator's IPv4 address brings its IPv6 twin, then, when a
//!   configured server is a public operator, the other operators follow at
//!   its port ([`expand_dns_servers`]): an IPv6-only network still reaches
//!   one;
//! - it is not a rotation: every query goes to the preferred server, at
//!   first the network's own; any answer, NXDOMAIN included, is an answer,
//!   but for a refusal or a failure (SERVFAIL) to look an address up;
//! - after [`RING_DARK_AFTER`] unanswered queries with no answer between
//!   them the ring is dark for [`RING_DARK_WINDOW`]: a lookup asks the host
//!   first then, and the ring after it; an exchange (the direct DNS path)
//!   asks the ring all the same;
//! - an address the host's resolver gives is dropped when a tunnel made it up
//!   (`host_answer`): behind a tunnel that answers every name itself, the
//!   host's first word would otherwise be a dial to nowhere for as long as
//!   the ring is dark;
//! - each attempt is bounded: [`QUERY_TIMEOUT`] a query,
//!   [`CONFIGURED_LOOKUP_BUDGET`] the configured servers,
//!   [`SYSTEM_LOOKUP_BUDGET`] the host's resolver.
//!
//! Unlike Go, which waits a preferred server out and asks the next one with
//! the next query: when the preferred server refuses, fails, or has said
//! nothing for [`SLOW_ANSWER`], the same query goes to all the others too,
//! [`HEAD_START`] apart in their order, and the first that looks the name up
//! answers it. That one is preferred from then on, unless the first was
//! merely slow or could not look up just this name (`Ring::ask`). Not all of
//! them from the start: a query that leaves for eight operators at once is
//! seen by the network and tells this client from others.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::net;

/// Unanswered queries in a row after which the ring is dark
/// (`ringDarkAfter`).
pub const RING_DARK_AFTER: u32 = 3;
/// How long a dark ring is asked after the host (`ringDarkWindow`).
pub const RING_DARK_WINDOW: Duration = Duration::from_secs(30);
/// One query's wait (`dnsQueryTimeout`).
pub const QUERY_TIMEOUT: Duration = Duration::from_millis(1500);
/// How long the preferred server is waited for before the others are asked
/// beside it.
pub const SLOW_ANSWER: Duration = Duration::from_millis(400);
/// How much later than the one before it in the list each other is asked.
pub const HEAD_START: Duration = Duration::from_millis(50);
/// The configured servers' whole attempt (`configuredLookupBudget`).
pub const CONFIGURED_LOOKUP_BUDGET: Duration = Duration::from_secs(4);
/// The host resolver's attempt (`systemLookupBudget`).
pub const SYSTEM_LOOKUP_BUDGET: Duration = Duration::from_secs(5);
/// Resolving a server given by name (`defaultDNSTimeout`).
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(3);
/// Attempts per family, as Go's resolver (`attempts: 2`).
pub const ATTEMPTS: usize = 2;
/// The largest answer read (`exchangeBufferSize`).
pub const ANSWER_BUFFER: usize = 4096;

/// `dnsIPv6Peer`: a public IPv4 resolver's IPv6 twin.
const IPV6_PEER: [(&str, &str); 6] = [
    ("1.1.1.1", "2606:4700:4700::1111"),
    ("1.0.0.1", "2606:4700:4700::1001"),
    ("8.8.8.8", "2001:4860:4860::8888"),
    ("8.8.4.4", "2001:4860:4860::8844"),
    ("9.9.9.9", "2620:fe::fe"),
    ("149.112.112.112", "2620:fe::9"),
];

/// `publicOperators`: the fallback order behind a public operator.
const PUBLIC_OPERATORS: [(&str, &str); 3] = [
    ("1.1.1.1", "2606:4700:4700::1111"),
    ("8.8.8.8", "2001:4860:4860::8888"),
    ("9.9.9.9", "2620:fe::fe"),
];

/// `SplitDNSServers`: the entries of a list separated by commas,
/// semicolons or white space.
#[must_use]
pub fn split_dns_servers(list: &str) -> Vec<&str> {
    list.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect()
}

/// `net.SplitHostPort`'s split, enough for the forms a list holds.
fn split_host_port(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        return Some((host, port));
    }
    let (host, port) = s.rsplit_once(':')?;
    (!host.contains(':')).then_some((host, port))
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `normalizeDNSServer`: `host`, `host:port` and `[v6]:port`.
fn normalize(server: &str) -> Option<String> {
    let t = server.trim();
    if t.is_empty() {
        return None;
    }
    if split_host_port(t).is_some() {
        return Some(t.to_owned());
    }
    Some(join_host_port(
        t.trim_matches(|c| c == '[' || c == ']'),
        "53",
    ))
}

fn ipv6_peer(host: &str) -> Option<&'static str> {
    IPV6_PEER
        .iter()
        .find(|(v4, _)| *v4 == host)
        .map(|(_, v6)| *v6)
}

/// `expandDNSServers`: each server normalised and followed by its IPv6
/// twin, duplicates dropped, order kept; the other public operators behind
/// them when one of them is a public operator.
#[must_use]
pub fn expand_dns_servers(servers: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(servers.len() * 2);
    let mut add = |addr: String| {
        if !out.contains(&addr) {
            out.push(addr);
        }
    };
    let mut public_port: Option<String> = None;
    for entry in servers {
        for server in split_dns_servers(entry) {
            let Some(addr) = normalize(server) else {
                continue;
            };
            if let Some((host, port)) = split_host_port(&addr) {
                if let Some(peer) = ipv6_peer(host) {
                    if public_port.is_none() {
                        public_port = Some(port.to_owned());
                    }
                    let twin = join_host_port(peer, port);
                    add(addr);
                    add(twin);
                    continue;
                }
            }
            add(addr);
        }
    }
    if let Some(port) = public_port {
        for (v4, v6) in PUBLIC_OPERATORS {
            add(join_host_port(v4, &port));
            add(join_host_port(v6, &port));
        }
    }
    out
}

/// The configured servers in preference order (`serverRing`).
#[derive(Debug)]
pub(crate) struct Ring {
    servers: Vec<String>,
    preferred: AtomicUsize,
    /// Whether the preferred server has ever answered.
    proven: AtomicBool,
    /// Unanswered queries since the last answer.
    silences: AtomicU32,
    /// When `silences` reached [`RING_DARK_AFTER`].
    dark_at: Mutex<Option<Instant>>,
}

impl Ring {
    fn new(servers: Vec<String>) -> Option<Self> {
        (!servers.is_empty()).then(|| Self {
            servers,
            preferred: AtomicUsize::new(0),
            proven: AtomicBool::new(false),
            silences: AtomicU32::new(0),
            dark_at: Mutex::new(None),
        })
    }

    fn dark_at(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.dark_at.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the servers went unanswered recently enough for that to
    /// still be the expectation; past the window the count starts over.
    pub(crate) fn dark(&self, now: Instant) -> bool {
        let mut at = self.dark_at();
        match *at {
            None => false,
            Some(t) if now.saturating_duration_since(t) <= RING_DARK_WINDOW => true,
            Some(_) => {
                *at = None;
                self.silences.store(0, Ordering::Relaxed);
                false
            }
        }
    }

    fn note_answer(&self) {
        self.silences.store(0, Ordering::Relaxed);
        *self.dark_at() = None;
    }

    /// A query nobody answered. The preferred server stays: all of them
    /// were asked, so none is known to be better.
    pub(crate) fn note_silence(&self) {
        if self.silences.fetch_add(1, Ordering::Relaxed) + 1 >= RING_DARK_AFTER {
            self.dark_at().get_or_insert_with(Instant::now);
        }
    }

    /// Prefers the server at `to`, which has answered, if the one at `from`
    /// still is the preferred one.
    fn prefer(&self, from: usize, to: usize) {
        let order = Ordering::Relaxed;
        if self
            .preferred
            .compare_exchange(from, to, order, order)
            .is_ok()
        {
            self.proven.store(true, order);
        }
    }

    /// A query socket to the preferred server, or the next one that can be
    /// reached (on an IPv6-only network the IPv4 ones cannot).
    async fn dial(&self) -> io::Result<(UdpSocket, usize)> {
        let count = self.servers.len();
        let start = self.preferred.load(Ordering::Relaxed) % count;
        let mut first: Option<io::Error> = None;
        for i in 0..count {
            let idx = (start + i) % count;
            match connect_udp(&self.servers[idx]).await {
                Ok(sock) => return Ok((sock, idx)),
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        Err(unreachable(first))
    }

    /// One query's answer, from the preferred server or, when that one is no
    /// use, from the first of the others that has one; telling the ring how
    /// it went. A refusal stands when nobody does better.
    async fn ask(self: &Arc<Self>, query: &[u8]) -> io::Result<Vec<u8>> {
        let (sock, idx) = self.dial().await?;
        let end = Instant::now() + QUERY_TIMEOUT;
        // A query still waiting when its lookup's budget ends it went
        // unanswered too.
        let mut waiting = Waiting {
            ring: self,
            done: false,
        };
        let query: Arc<[u8]> = query.into();
        let mut own = tokio::task::JoinSet::new();
        own.spawn(tokio::time::timeout_at(
            end,
            exchange_on(sock, query.clone()),
        ));
        let mut others = tokio::task::JoinSet::new();
        let mut kept = Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
        let slow = tokio::time::sleep(SLOW_ANSWER);
        tokio::pin!(slow);
        let mut asked_others = false;
        let answer = loop {
            let ask_others = tokio::select! {
                Some(done) = own.join_next() => match done {
                    Ok(Ok(Ok(answer))) if looked_up(&query, &answer) => break Some((idx, answer)),
                    Ok(Ok(said)) => {
                        kept = said;
                        true
                    }
                    _ => true,
                },
                Some(done) = others.join_next() => {
                    if let Ok(Some(answer)) = done {
                        break Some(answer);
                    }
                    false
                }
                () = &mut slow, if !asked_others => true,
                else => break None,
            };
            if ask_others && !asked_others {
                asked_others = true;
                self.ask_others(idx, &query, end, &mut others);
            }
        };
        waiting.done = true;
        match answer {
            Some((from, answer)) => {
                self.note_answer();
                let failed = matches!(&kept, Ok(said) if rcode(said) == Some(RCODE_SERVFAIL));
                if from == idx {
                    self.prefer(idx, idx);
                } else if !failed {
                    self.judge(idx, from, own);
                }
                Ok(answer)
            }
            None => {
                match &kept {
                    Ok(_) => self.note_answer(),
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => self.note_silence(),
                    Err(_) => {}
                }
                kept
            }
        }
    }

    /// Asks every server but the one at `idx`, [`HEAD_START`] apart in the
    /// list's order from it on. A task ends with an answer about the name,
    /// or with nothing.
    fn ask_others(
        &self,
        idx: usize,
        query: &Arc<[u8]>,
        end: Instant,
        others: &mut tokio::task::JoinSet<Option<(usize, Vec<u8>)>>,
    ) {
        let count = self.servers.len();
        let mut wait = Duration::ZERO;
        for i in 1..count {
            let at = (idx + i) % count;
            let (server, query, after) = (self.servers[at].clone(), query.clone(), wait);
            others.spawn(async move {
                tokio::time::sleep(after).await;
                let sock = connect_udp(&server).await.ok()?;
                let exchange = exchange_on(sock, query.clone());
                let answer = tokio::time::timeout_at(end, exchange).await.ok()?.ok()?;
                let told = !matches!(rcode(&answer), None | Some(RCODE_SERVFAIL | RCODE_REFUSED));
                (told && answer.get(..2) == query.get(..2)).then_some((at, answer))
            });
            wait += HEAD_START;
        }
    }

    /// The server at `from` answered in place of the one at `idx`. It is
    /// preferred now if that one has already refused or failed (`own` is
    /// over) or never answered anything, and when that one says nothing to
    /// the end of its time; a server that was only slow with this name
    /// stays.
    fn judge(
        self: &Arc<Self>,
        idx: usize,
        from: usize,
        mut own: tokio::task::JoinSet<Result<io::Result<Vec<u8>>, tokio::time::error::Elapsed>>,
    ) {
        if own.is_empty() || !self.proven.load(Ordering::Relaxed) {
            return self.prefer(idx, from);
        }
        let ring = self.clone();
        tokio::spawn(async move {
            if !matches!(own.join_next().await, Some(Ok(Ok(Ok(_))))) {
                ring.prefer(idx, from);
            }
        });
    }
}

/// Sends `query` on `sock` and reads one answer.
async fn exchange_on(sock: UdpSocket, query: Arc<[u8]>) -> io::Result<Vec<u8>> {
    sock.send(&query).await?;
    let mut buf = vec![0u8; ANSWER_BUFFER];
    let n = sock.recv(&mut buf).await?;
    buf.truncate(n);
    Ok(buf)
}

/// Whether `answer` is one about the name: not a refusal, nor a failure, to
/// look an address up.
fn looked_up(query: &[u8], answer: &[u8]) -> bool {
    !matches!(rcode(answer), Some(RCODE_SERVFAIL | RCODE_REFUSED)) || !asks_address(query)
}

/// An answer's response code.
fn rcode(answer: &[u8]) -> Option<u8> {
    answer.get(3).map(|b| b & 0x0f)
}

/// Whether a query's question is for an address (A or AAAA). A server that
/// refuses another type (HTTPS, ANY) has still looked names up.
fn asks_address(query: &[u8]) -> bool {
    skip_name(query, 12)
        .and_then(|at| query.get(at..at + 2))
        .is_some_and(|t| matches!(u16::from_be_bytes([t[0], t[1]]), TYPE_A | TYPE_AAAA))
}

struct Waiting<'a> {
    ring: &'a Ring,
    done: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.ring.note_silence();
        }
    }
}

fn unreachable(first: Option<io::Error>) -> io::Error {
    let what = "no configured dns server could be reached";
    match first {
        Some(e) => io::Error::new(e.kind(), format!("{what}: {e}")),
        None => io::Error::new(io::ErrorKind::NotConnected, what),
    }
}

/// A connected, protected UDP socket to `server`; a scoped link-local
/// address (`fe80::1%pdp_ip0`) by its interface, a name by the host's
/// resolver.
async fn connect_udp(server: &str) -> io::Result<UdpSocket> {
    let addr = server_addr(server).await?;
    let sock = net::udp_socket(addr.ip()).await?;
    sock.connect(addr).await?;
    Ok(sock)
}

async fn server_addr(server: &str) -> io::Result<SocketAddr> {
    if let Ok(a) = server.parse::<SocketAddr>() {
        return Ok(a);
    }
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad dns server {server:?}"),
        )
    };
    let (host, port) = split_host_port(server).ok_or_else(bad)?;
    let port: u16 = port.parse().map_err(|_| bad())?;
    if let Some((ip, zone)) = host.split_once('%') {
        let ip: Ipv6Addr = ip.parse().map_err(|_| bad())?;
        let scope = zone
            .parse::<u32>()
            .ok()
            .or_else(|| crate::sys::if_index(zone))
            .ok_or_else(bad)?;
        return Ok(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope)));
    }
    match tokio::time::timeout(DEFAULT_DNS_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(mut addrs)) => addrs.next().ok_or_else(bad),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")),
    }
}

/// A resolver over a ring (`protect.Resolver`). The process has one,
/// behind [`set_servers`], [`lookup`], [`has_servers`] and [`exchange`].
#[derive(Debug)]
pub struct Resolver {
    ring: Mutex<Option<Arc<Ring>>>,
    /// Whether the host's resolver is asked (Go's `system`; the tests turn
    /// it off).
    system: bool,
    /// What the host's resolver says, in a test.
    #[cfg(test)]
    host_says: Vec<IpAddr>,
}

static DEFAULT: Resolver = Resolver::new();

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Resolver {
    /// A resolver with no servers, which asks only the host.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ring: Mutex::new(None),
            system: true,
            #[cfg(test)]
            host_says: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn without_system(servers: &str) -> Self {
        let r = Self {
            system: false,
            ..Self::new()
        };
        r.set_servers(servers);
        r
    }

    /// One whose host answers every name with `says`.
    #[cfg(test)]
    pub(crate) fn with_host(servers: &str, says: IpAddr) -> Self {
        let r = Self {
            host_says: vec![says],
            ..Self::new()
        };
        r.set_servers(servers);
        r
    }

    /// What the host's resolver says of `host`.
    async fn ask_host(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        #[cfg(test)]
        if !self.host_says.is_empty() {
            return host_answer(self.host_says.clone());
        }
        system_lookup(host).await
    }

    /// Replaces the servers (`SetServers`): lookups in flight finish on the
    /// old ring.
    pub fn set_servers(&self, servers: &str) {
        let ring = Ring::new(expand_dns_servers(&split_dns_servers(servers))).map(Arc::new);
        *self.ring.lock().unwrap_or_else(PoisonError::into_inner) = ring;
    }

    pub(crate) fn ring(&self) -> Option<Arc<Ring>> {
        self.ring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The expanded servers in the order they are asked (`Servers`).
    pub fn servers(&self) -> Vec<String> {
        self.ring().map(|r| r.servers.clone()).unwrap_or_default()
    }

    /// Whether any server is configured (`HasServers`).
    pub fn has_servers(&self) -> bool {
        self.ring().is_some()
    }

    /// Sends `query` as it is and returns the answer as sent (`Exchange`,
    /// `Ring::ask`). A dark ring is asked all the same, and the query is
    /// not retried here, since the resolver that sent it will.
    ///
    /// # Errors
    /// No servers, none reachable, the socket's error, or silence.
    pub async fn exchange(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let ring = self.ring().ok_or_else(|| unreachable(None))?;
        ring.ask(query)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("read answer: {e}")))
    }

    /// The addresses of `host`, IPv4 first (`LookupFamilies`): a literal is
    /// itself; a name is asked of the servers, then of the host, each on a
    /// budget; servers that just went dark are asked after the host.
    ///
    /// # Errors
    /// No address from either, with what each said.
    pub async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let bare = host.split_once('%').map_or(host, |(ip, _)| ip);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let Some(ring) = self.ring() else {
            if !self.system {
                return Err(lookup_error(host, Some(&unreachable(None)), None));
            }
            return match self.ask_host(host).await {
                Ok(ips) => Ok(ips),
                Err(e) => Err(lookup_error(host, None, Some(&e))),
            };
        };
        let dark = self.system && ring.dark(Instant::now());
        let mut configured = None;
        if !dark {
            match configured_lookup(&ring, host).await {
                Ok(ips) => return Ok(ips),
                Err(e) => configured = Some(e),
            }
            if !self.system {
                return Err(lookup_error(host, configured.as_ref(), None));
            }
        }
        let system = match self.ask_host(host).await {
            Ok(ips) => return Ok(ips),
            Err(e) => e,
        };
        if dark {
            // The host had nothing either: the servers get their turn.
            match configured_lookup(&ring, host).await {
                Ok(ips) => return Ok(ips),
                Err(e) => configured = Some(e),
            }
        }
        Err(lookup_error(host, configured.as_ref(), Some(&system)))
    }
}

/// `lookupError`: which resolver was asked and what each said.
fn lookup_error(
    host: &str,
    configured: Option<&io::Error>,
    system: Option<&io::Error>,
) -> io::Error {
    let mut parts = Vec::with_capacity(2);
    if let Some(e) = configured {
        parts.push(format!("configured servers: {e}"));
    }
    if let Some(e) = system {
        parts.push(format!("host resolver: {e}"));
    }
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("lookup {host}: {}", parts.join("; ")),
    )
}

/// Whether `ip` is of a block that a tunnel in front of this client makes
/// addresses up in, one for every name it is asked for: 100.64.0.0/10 (hev on
/// phones, Windows and Linux) and 198.18.0.0/15 (hev on a Mac, the core's
/// FakeDNS).
fn made_up(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            (a == 100 && b & 0xc0 == 64) || (a == 198 && b & 0xfe == 18)
        }
        IpAddr::V6(_) => false,
    }
}

fn no_addresses() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "no such host")
}

/// Both families on the servers, concurrently, within
/// [`CONFIGURED_LOOKUP_BUDGET`]; an error unless some address came.
async fn configured_lookup(ring: &Arc<Ring>, host: &str) -> io::Result<Vec<IpAddr>> {
    let both = async {
        let (v4, v6) = tokio::join!(
            lookup_family(ring, host, TYPE_A),
            lookup_family(ring, host, TYPE_AAAA)
        );
        match (v4, v6) {
            (Ok(mut a), Ok(b)) => {
                a.extend(b);
                Ok(a)
            }
            (Ok(a), Err(e)) | (Err(e), Ok(a)) if a.is_empty() => Err(e),
            (Ok(a), Err(_)) | (Err(_), Ok(a)) => Ok(a),
            (Err(e), Err(_)) => Err(e),
        }
    };
    match tokio::time::timeout(CONFIGURED_LOOKUP_BUDGET, both).await {
        Ok(Ok(ips)) if !ips.is_empty() => Ok(ips),
        Ok(Ok(_)) => Err(no_addresses()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")),
    }
}

/// One family, up to [`ATTEMPTS`] queries: an answer ends it, an empty or
/// NXDOMAIN one too, and so does a refusal; a server failure or a silence
/// tries again. A query has asked every server before it ends in silence
/// ([`Ring::ask`]), so there is no list left to walk here.
async fn lookup_family(ring: &Arc<Ring>, host: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
    let mut last = no_addresses();
    for _ in 0..ATTEMPTS {
        let id: u16 = rand::random();
        let q = build_query(id, host, qtype)?;
        let msg = match ring.ask(&q).await {
            Ok(msg) => msg,
            Err(e) => {
                last = e;
                continue;
            }
        };
        match rcode(&msg) {
            Some(RCODE_REFUSED) => return Err(io::Error::other("server misbehaving")),
            Some(RCODE_SERVFAIL) => {
                last = io::Error::other("server misbehaving");
                continue;
            }
            Some(RCODE_NXDOMAIN) if parse_answer(&msg, id, qtype).is_some() => {
                return Err(no_addresses());
            }
            _ => {}
        }
        match parse_answer(&msg, id, qtype) {
            Some(ips) => return Ok(ips),
            None => last = io::Error::new(io::ErrorKind::InvalidData, "dns: malformed answer"),
        }
    }
    Err(last)
}

const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;

/// The host's resolver within [`SYSTEM_LOOKUP_BUDGET`]: inside an iOS
/// packet tunnel it points into the tunnel itself.
async fn system_lookup(host: &str) -> io::Result<Vec<IpAddr>> {
    match tokio::time::timeout(SYSTEM_LOOKUP_BUDGET, tokio::net::lookup_host((host, 0))).await {
        Ok(Ok(addrs)) => host_answer(addrs.map(|a| a.ip()).collect()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")),
    }
}

/// The host's answer, IPv4 first. Where this client's sockets are let past a
/// tunnel, the host's resolver may be that tunnel, and what the tunnel made
/// up is no answer.
fn host_answer(mut ips: Vec<IpAddr>) -> io::Result<Vec<IpAddr>> {
    if net::has_protector() {
        ips.retain(|ip| !made_up(*ip));
    }
    ips.sort_by_key(IpAddr::is_ipv6);
    if ips.is_empty() {
        Err(no_addresses())
    } else {
        Ok(ips)
    }
}

/// Sets the process resolver's servers ([`Resolver::set_servers`]).
pub fn set_servers(servers: &str) {
    DEFAULT.set_servers(servers);
}

/// [`Resolver::lookup`] on the process resolver.
///
/// # Errors
/// As [`Resolver::lookup`].
pub async fn lookup(host: &str) -> io::Result<Vec<IpAddr>> {
    DEFAULT.lookup(host).await
}

/// [`Resolver::has_servers`] on the process resolver.
pub fn has_servers() -> bool {
    DEFAULT.has_servers()
}

/// [`Resolver::exchange`] on the process resolver.
///
/// # Errors
/// As [`Resolver::exchange`].
pub async fn exchange(query: &[u8]) -> io::Result<Vec<u8>> {
    DEFAULT.exchange(query).await
}

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// A recursive query for `name`, type `qtype`.
///
/// # Errors
/// `InvalidInput` for a name DNS cannot carry.
pub fn build_query(id: u16, name: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let mut q = Vec::with_capacity(18 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|&l| (1..64).contains(&l))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "dns: bad name"))?;
        q.push(len);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Ok(q)
}

/// The addresses of type `qtype` in an answer to query `id`.
pub fn parse_answer(msg: &[u8], id: u16, qtype: u16) -> Option<Vec<IpAddr>> {
    if msg.len() < 12 || u16::from_be_bytes([msg[0], msg[1]]) != id || msg[2] & 0x80 == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]);
    let an = u16::from_be_bytes([msg[6], msg[7]]);
    let mut at = 12;
    for _ in 0..qd {
        at = skip_name(msg, at)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        at = skip_name(msg, at)?;
        let head = msg.get(at..at + 10)?;
        let rtype = u16::from_be_bytes([head[0], head[1]]);
        let rdlen = usize::from(u16::from_be_bytes([head[8], head[9]]));
        let data = msg.get(at + 10..at + 10 + rdlen)?;
        match (rtype, qtype, rdlen) {
            (TYPE_A, TYPE_A, 4) => out.push(IpAddr::V4(Ipv4Addr::new(
                data[0], data[1], data[2], data[3],
            ))),
            (TYPE_AAAA, TYPE_AAAA, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(data);
                out.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
            _ => {}
        }
        at += 10 + rdlen;
    }
    Some(out)
}

fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)?;
        if len & 0xc0 == 0xc0 {
            return Some(at + 2);
        }
        if len == 0 {
            return Some(at + 1);
        }
        at += 1 + usize::from(len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_and_its_answer() {
        let q = build_query(0x1234, "a.example", TYPE_A).unwrap();
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[12..], b"\x01a\x07example\x00\x00\x01\x00\x01");
        let mut ans = q.clone();
        ans[2] |= 0x80;
        ans[7] = 1;
        ans.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        assert_eq!(
            parse_answer(&ans, 0x1234, TYPE_A).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]
        );
        assert!(parse_answer(&ans, 0x9999, TYPE_A).is_none());
        assert!(build_query(1, &"x".repeat(64), TYPE_A).is_err());
    }

    #[test]
    fn the_list_expands_as_go_expands_it() {
        // resolver_test.go's vectors at 2d4266af.
        let cf = "1.1.1.1:53";
        let cases: &[(&[&str], &[&str])] = &[
            (
                &[cf],
                &[
                    cf,
                    "[2606:4700:4700::1111]:53",
                    "8.8.8.8:53",
                    "[2001:4860:4860::8888]:53",
                    "9.9.9.9:53",
                    "[2620:fe::fe]:53",
                ],
            ),
            (
                &["8.8.8.8"],
                &[
                    "8.8.8.8:53",
                    "[2001:4860:4860::8888]:53",
                    "1.1.1.1:53",
                    "[2606:4700:4700::1111]:53",
                    "9.9.9.9:53",
                    "[2620:fe::fe]:53",
                ],
            ),
            (&["2620:fe::fe"], &["[2620:fe::fe]:53"]),
            (&["resolver.example:5353"], &["resolver.example:5353"]),
            (
                &["1.1.1.1", cf, "9.9.9.9"],
                &[
                    cf,
                    "[2606:4700:4700::1111]:53",
                    "9.9.9.9:53",
                    "[2620:fe::fe]:53",
                    "8.8.8.8:53",
                    "[2001:4860:4860::8888]:53",
                ],
            ),
            (
                &["", "   ", "1.0.0.1:53"],
                &[
                    "1.0.0.1:53",
                    "[2606:4700:4700::1001]:53",
                    "1.1.1.1:53",
                    "[2606:4700:4700::1111]:53",
                    "8.8.8.8:53",
                    "[2001:4860:4860::8888]:53",
                    "9.9.9.9:53",
                    "[2620:fe::fe]:53",
                ],
            ),
            (&["10.0.0.1:53"], &["10.0.0.1:53"]),
            (
                &["10.0.0.1:53, fe80::1%pdp_ip0 1.1.1.1:53"],
                &[
                    "10.0.0.1:53",
                    "[fe80::1%pdp_ip0]:53",
                    "1.1.1.1:53",
                    "[2606:4700:4700::1111]:53",
                    "8.8.8.8:53",
                    "[2001:4860:4860::8888]:53",
                    "9.9.9.9:53",
                    "[2620:fe::fe]:53",
                ],
            ),
            // The order the app asks for behind the network's own servers.
            (
                &["10.0.0.1:53,77.88.8.8:53,9.9.9.9:53"],
                &[
                    "10.0.0.1:53",
                    "77.88.8.8:53",
                    "9.9.9.9:53",
                    "[2620:fe::fe]:53",
                    "1.1.1.1:53",
                    "[2606:4700:4700::1111]:53",
                    "8.8.8.8:53",
                    "[2001:4860:4860::8888]:53",
                ],
            ),
        ];
        for (input, want) in cases {
            let got = expand_dns_servers(input);
            assert_eq!(got, *want, "{input:?}");
            for addr in &got {
                assert!(split_host_port(addr).is_some(), "{addr} is not dialable");
            }
        }
        assert_eq!(
            split_dns_servers(" 10.0.0.1:53, fe80::1%pdp_ip0 ;1.1.1.1 "),
            ["10.0.0.1:53", "fe80::1%pdp_ip0", "1.1.1.1"]
        );
        assert!(split_dns_servers(" , ; ").is_empty());
    }

    /// A DNS server on loopback: it answers A queries with `Answer`, says
    /// NXDOMAIN, refuses, fails, keeps quiet, or says after a while that
    /// there is no address, and counts what it was asked.
    #[derive(Clone, Copy)]
    enum Fake {
        Answer([u8; 4]),
        NxDomain,
        Refused,
        Failed,
        Silent,
        Slow(Duration),
    }

    struct FakeDns {
        addr: String,
        asked: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl FakeDns {
        async fn start(mode: Fake) -> Self {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap().to_string();
            let asked = Arc::new(AtomicUsize::new(0));
            let count = asked.clone();
            let task = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                    count.fetch_add(1, Ordering::SeqCst);
                    let q = &buf[..n];
                    let mut r = q.to_vec();
                    r[2] |= 0x80;
                    match mode {
                        Fake::Silent => continue,
                        Fake::NxDomain => r[3] = (r[3] & 0xf0) | RCODE_NXDOMAIN,
                        Fake::Refused => r[3] = (r[3] & 0xf0) | RCODE_REFUSED,
                        Fake::Failed => r[3] = (r[3] & 0xf0) | RCODE_SERVFAIL,
                        Fake::Slow(by) => tokio::time::sleep(by).await,
                        Fake::Answer(ip) => {
                            if u16::from_be_bytes([q[n - 4], q[n - 3]]) == TYPE_A {
                                r[7] = 1;
                                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                                r.extend_from_slice(&ip);
                            }
                        }
                    }
                    let _ = sock.send_to(&r, from).await;
                }
            });
            Self { addr, asked, task }
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    impl Drop for FakeDns {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[tokio::test]
    async fn nxdomain_is_an_answer_not_a_silence() {
        crate::testing::bounded(async {
            let srv = FakeDns::start(Fake::NxDomain).await;
            let r = Resolver::without_system(&srv.addr);
            for _ in 0..RING_DARK_AFTER + 1 {
                let e = r.lookup("gone.test").await.unwrap_err();
                assert!(e.to_string().ends_with("no such host"), "{e}");
            }
            let ring = r.ring().unwrap();
            assert!(
                !ring.dark(Instant::now()),
                "a name that does not exist darkens nothing"
            );
            assert_eq!(ring.silences.load(Ordering::Relaxed), 0);
            // A query a family, each answered once: NXDOMAIN is not asked again.
            assert_eq!(srv.asked(), 2 * (RING_DARK_AFTER as usize + 1));
        })
        .await;
    }

    #[tokio::test]
    async fn an_exchange_asks_the_ring_while_it_is_dark() {
        crate::testing::bounded(async {
            let srv = FakeDns::start(Fake::Answer([10, 0, 0, 1])).await;
            let r = Resolver::without_system(&srv.addr);
            let ring = r.ring().unwrap();
            for _ in 0..RING_DARK_AFTER {
                ring.note_silence();
            }
            assert!(ring.dark(Instant::now()));
            let q = build_query(0x1234, "a.ru", TYPE_A).unwrap();
            let resp = r.exchange(&q).await.unwrap();
            assert_eq!(
                parse_answer(&resp, 0x1234, TYPE_A).unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
            );
            assert_eq!(srv.asked(), 1);
            assert!(!ring.dark(Instant::now()), "an answer ends the darkness");
        })
        .await;
    }

    /// A silent server costs the first query a moment and the next none.
    #[tokio::test]
    async fn a_silent_server_gives_way_within_the_same_query() {
        crate::testing::bounded(async {
            let silent = FakeDns::start(Fake::Silent).await;
            let answering = FakeDns::start(Fake::Answer([10, 0, 0, 1])).await;
            let r = Resolver::without_system(&format!("{},{}", silent.addr, answering.addr));
            let q = build_query(0x1234, "a.ru", TYPE_A).unwrap();
            let start = Instant::now();
            r.exchange(&q).await.unwrap();
            assert!(start.elapsed() < QUERY_TIMEOUT, "{:?}", start.elapsed());
            assert_eq!((silent.asked(), answering.asked()), (1, 1));
            let start = Instant::now();
            r.exchange(&q).await.unwrap();
            assert!(start.elapsed() < SLOW_ANSWER, "{:?}", start.elapsed());
            assert_eq!((silent.asked(), answering.asked()), (1, 2));
        })
        .await;
    }

    /// The network's own server that takes long over one name keeps its
    /// place: names go on being asked of it alone. One that has stopped
    /// answering loses it.
    #[tokio::test]
    async fn a_server_that_was_only_slow_stays_preferred() {
        crate::testing::bounded(async {
            let own = FakeDns::start(Fake::Slow(SLOW_ANSWER + Duration::from_millis(300))).await;
            let other = FakeDns::start(Fake::Answer([10, 0, 0, 2])).await;
            let r = Resolver::without_system(&format!("{},{}", own.addr, other.addr));
            let ring = r.ring().unwrap();
            let q = build_query(0x1234, "a.ru", TYPE_A).unwrap();
            ring.prefer(0, 0);
            r.exchange(&q).await.unwrap();
            assert_eq!((own.asked(), other.asked()), (1, 1), "the other's answer");
            tokio::time::sleep(QUERY_TIMEOUT).await;
            assert_eq!(ring.preferred.load(Ordering::Relaxed), 0);

            let silent = FakeDns::start(Fake::Silent).await;
            let r = Resolver::without_system(&format!("{},{}", silent.addr, other.addr));
            let ring = r.ring().unwrap();
            ring.prefer(0, 0);
            r.exchange(&q).await.unwrap();
            assert_eq!(ring.preferred.load(Ordering::Relaxed), 0);
            tokio::time::sleep(QUERY_TIMEOUT).await;
            assert_eq!(ring.preferred.load(Ordering::Relaxed), 1);
        })
        .await;
    }

    /// The network's own server is the only one asked while it answers.
    #[tokio::test]
    async fn a_working_server_is_asked_alone() {
        crate::testing::bounded(async {
            let own = FakeDns::start(Fake::Answer([10, 0, 0, 1])).await;
            let other = FakeDns::start(Fake::Answer([10, 0, 0, 2])).await;
            let r = Resolver::without_system(&format!("{},{}", own.addr, other.addr));
            r.lookup("space.example").await.unwrap();
            assert_eq!((own.asked(), other.asked()), (2, 0));
        })
        .await;
    }

    /// A refusal is no answer about the name: the servers behind the one
    /// that refused are asked, silent ones among them, and the one that
    /// answered is preferred after it.
    #[tokio::test]
    async fn a_refusing_server_gives_way_to_one_that_answers() {
        crate::testing::bounded(async {
            let refusing = FakeDns::start(Fake::Refused).await;
            let silent = FakeDns::start(Fake::Silent).await;
            let answering = FakeDns::start(Fake::Answer([10, 0, 0, 1])).await;
            let list = format!("{},{},{}", refusing.addr, silent.addr, answering.addr);
            let r = Resolver::without_system(&list);
            let q = build_query(0x1234, "a.ru", TYPE_A).unwrap();
            for _ in 0..2 {
                let resp = r.exchange(&q).await.unwrap();
                assert_eq!(
                    parse_answer(&resp, 0x1234, TYPE_A).unwrap(),
                    vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
                );
            }
            assert_eq!(
                (refusing.asked(), silent.asked(), answering.asked()),
                (1, 1, 2)
            );
            let r = Resolver::without_system(&list);
            assert_eq!(
                r.lookup("space.example").await.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
            );
        })
        .await;
    }

    /// A server that cannot look the name up (its own upstream is gone, or
    /// this one name is broken) has another do it, and stays the preferred
    /// one: it may know the next name.
    #[tokio::test]
    async fn a_failed_lookup_is_done_by_another_and_moves_nothing() {
        crate::testing::bounded(async {
            let failing = FakeDns::start(Fake::Failed).await;
            let answering = FakeDns::start(Fake::Answer([10, 0, 0, 1])).await;
            let r = Resolver::without_system(&format!("{},{}", failing.addr, answering.addr));
            for _ in 0..2 {
                assert_eq!(
                    r.lookup("space.example").await.unwrap(),
                    vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
                );
            }
            assert_eq!(r.ring().unwrap().preferred.load(Ordering::Relaxed), 0);
            assert_eq!((failing.asked(), answering.asked()), (4, 4));
        })
        .await;
    }

    /// With nobody to do better the refusal is the answer, and a refusal of
    /// another type than an address asks nobody else.
    #[tokio::test]
    async fn a_refusal_stands_when_nobody_answers_better() {
        crate::testing::bounded(async {
            let first = FakeDns::start(Fake::Refused).await;
            let second = FakeDns::start(Fake::Refused).await;
            let r = Resolver::without_system(&format!("{},{}", first.addr, second.addr));
            let https = build_query(7, "a.ru", 65).unwrap();
            let resp = r.exchange(&https).await.unwrap();
            assert_eq!(rcode(&resp), Some(RCODE_REFUSED));
            assert_eq!((first.asked(), second.asked()), (1, 0));
            let a = build_query(7, "a.ru", TYPE_A).unwrap();
            let resp = r.exchange(&a).await.unwrap();
            assert_eq!(rcode(&resp), Some(RCODE_REFUSED));
            assert_eq!((first.asked(), second.asked()), (2, 1));
            let e = r.lookup("space.example").await.unwrap_err();
            assert!(e.to_string().ends_with("server misbehaving"), "{e}");
            assert_eq!((first.asked(), second.asked()), (4, 3));
        })
        .await;
    }

    /// The network's two servers at the head of the ring, both silent, and
    /// an operator behind them that answers: the lookup gets its answer in
    /// the first query's time, and no server's silence is waited out.
    #[tokio::test]
    async fn two_silent_servers_do_not_hide_the_one_behind_them() {
        crate::testing::bounded(async {
            let first = FakeDns::start(Fake::Silent).await;
            let second = FakeDns::start(Fake::Silent).await;
            let answering = FakeDns::start(Fake::Answer([10, 0, 0, 1])).await;
            let r = Resolver::without_system(&format!(
                "{},{},{}",
                first.addr, second.addr, answering.addr
            ));
            let start = Instant::now();
            assert_eq!(
                r.lookup("space.example").await.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
            );
            assert!(start.elapsed() < QUERY_TIMEOUT, "{:?}", start.elapsed());
            // One query a family for each server.
            assert_eq!(
                (first.asked(), second.asked(), answering.asked()),
                (2, 2, 2)
            );
            assert!(!r.ring().unwrap().dark(Instant::now()));
        })
        .await;
    }

    /// Past a tunnel the host's resolver may be the tunnel itself, which has
    /// an address of its own making for any name. Dialed past it, that
    /// address is nobody's: the servers get their turn, those that just went
    /// dark too. With no tunnel to get past the host's word stands.
    #[tokio::test]
    async fn an_address_a_tunnel_made_up_is_no_answer() {
        crate::testing::bounded(async {
            struct Lets;
            impl net::PeerProtector for Lets {
                fn allows(&self, _: net::RawFd, _: Option<SocketAddr>) -> bool {
                    true
                }
            }
            for says in ["100.64.0.7", "198.18.0.7", "198.19.255.254"] {
                let says: IpAddr = says.parse().unwrap();
                let server = FakeDns::start(Fake::Answer([10, 0, 0, 1])).await;
                let r = Resolver::with_host(&server.addr, says);
                let past_a_tunnel = net::Scope {
                    protector: Some(Arc::new(Lets)),
                    lookup: None,
                };
                for _ in 0..RING_DARK_AFTER {
                    r.ring().unwrap().note_silence();
                }
                assert_eq!(
                    r.lookup("space.example").await.unwrap(),
                    vec![says],
                    "nothing to get past: a dark ring is asked after the host"
                );
                assert_eq!(
                    net::scoped(past_a_tunnel, r.lookup("space.example"))
                        .await
                        .unwrap(),
                    vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]
                );
            }
        })
        .await;
    }

    /// One silent server is still asked twice a family, and no more.
    #[tokio::test]
    async fn a_single_silent_server_keeps_its_two_attempts() {
        crate::testing::bounded(async {
            let silent = FakeDns::start(Fake::Silent).await;
            let r = Resolver::without_system(&silent.addr);
            let e = r.lookup("space.example").await.unwrap_err();
            assert!(e.to_string().contains("i/o timeout"), "{e}");
            assert_eq!(silent.asked(), 2 * ATTEMPTS);
        })
        .await;
    }

    #[tokio::test]
    async fn a_literal_needs_no_lookup() {
        crate::testing::bounded(a_literal_needs_no_lookup_body()).await;
    }

    async fn a_literal_needs_no_lookup_body() {
        assert_eq!(
            lookup("127.0.0.1").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
    }
}
