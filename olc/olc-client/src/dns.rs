// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! DNS over the stream, and direct DNS (dns.go).
//!
//! Behind a tun2socks every resolver query arrives as a SOCKS UDP datagram
//! to port 53. The datagram lane is lossy, and a lost query is a resolver
//! retry seconds later, so a port-53 datagram is answered over a smux
//! stream instead: the CONNECT the TCP path sends, to the resolver's port
//! 53, then one RFC 7766 query and response (a two-byte length first). A
//! query for a name the direct rules cover goes, as it is, to the resolver
//! ring over a protected socket instead.
//!
//! A query for one of the tunnel's own resolvers ([`TUN_RESOLVERS`]) goes
//! to whichever operator works from the exit ([`Operators`]): the first one
//! is asked of all of them at once, and the one that answers it is asked
//! alone from then on. An operator that turns away the exit's country
//! (OpenDNS answers France REFUSED) left every name unanswered while fixed
//! addresses worked. Go's client asks the named resolver alone.
//!
//! Bounded: at most [`MAX_IN_FLIGHT`] queries, each ending within
//! [`QUERY_DEADLINE`]; past the cap a query takes the lane.

use std::future::Future;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt as _};
use olc_smux::{Session, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::client::Inner;
use crate::socks::host_text;
use crate::tunnel::send_connect;
use crate::udp::{Addr, Datagram, Reply};

/// The resolver port.
pub const DNS_PORT: u16 = 53;
/// The largest message RFC 7766 frames (`dnsMaxMessageSize`).
pub const MAX_MESSAGE: usize = 65535;
/// One query end to end (`dnsQueryDeadline`).
pub const QUERY_DEADLINE: Duration = Duration::from_secs(5);

/// The resolvers the iPhone app's tunnel names to the system
/// (`Tun.dnsThroughSocks`): nobody chose them, so any operator may answer
/// in their place. A query to any other address is somebody's own choice
/// and is asked of that address alone.
pub const TUN_RESOLVERS: [&str; 2] = ["208.67.222.222", "208.67.220.220"];
/// Who is asked beside a resolver of the tunnel's.
pub const OPERATORS: [&str; 3] = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];
/// Who is asked when all of those refuse, fail or say nothing.
pub const RESERVE_OPERATOR: &str = "77.88.8.8";
/// An operator is waited for three times as long as its last answer took,
/// and this long at least, before the others are asked beside it. A refusal
/// or a failure waits for nothing.
pub const SILENCE_MIN: Duration = Duration::from_millis(700);
/// The longest that wait gets.
pub const SILENCE_MAX: Duration = Duration::from_secs(2);

/// How many lost lookups the ordinary log shows; the rest go to the debug
/// log. A lookup that never comes back is otherwise silent (the resolver
/// asks again), and a report without the debug switch could not say why
/// names failed while fixed addresses worked.
const LOST_SHOWN: u32 = 8;
static LOST: AtomicU32 = AtomicU32::new(0);

/// A lost lookup: in the ordinary log for the first [`LOST_SHOWN`], then in
/// the debug log.
fn lost(path: &str, why: &dyn std::fmt::Display) {
    let n = LOST.fetch_add(1, Ordering::Relaxed);
    if n < LOST_SHOWN {
        crate::info!("{path}: a lookup was lost ({why}); {} so far", n + 1);
    } else {
        crate::debug!("{path}: a lookup was lost ({why})");
    }
}

/// Queries at once (`dnsMaxInFlight`).
pub const MAX_IN_FLIGHT: usize = 64;

/// Why a stream exchange failed.
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    /// The stream failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// `errDNSResponseEmpty`.
    #[error("empty dns response")]
    Empty,
}

/// `exchangeTCPDNS`: one framed query, one framed response.
///
/// # Errors
/// [`ExchangeError`].
pub async fn exchange_tcp<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>, ExchangeError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len()).map_err(|_| std::io::Error::other("query too large"))?;
    let mut msg = Vec::with_capacity(2 + query.len());
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(query);
    stream.write_all(&msg).await?;
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let n = usize::from(u16::from_be_bytes(hdr));
    if n == 0 {
        return Err(ExchangeError::Empty);
    }
    let mut response = vec![0u8; n];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

const SERVFAIL: u8 = 2;
const REFUSED: u8 = 5;

/// An answer's response code; a message too short for one says as little as
/// a SERVFAIL.
fn rcode(resp: &[u8]) -> u8 {
    resp.get(3).map_or(SERVFAIL, |b| b & 0x0f)
}

/// Which operator answers for the tunnel's resolvers. Its place is 1 for the
/// resolver the query names, then [`OPERATORS`] and [`RESERVE_OPERATOR`].
#[derive(Debug, Default)]
pub(crate) struct Operators {
    /// The place of the one that works; 0 until one has answered.
    works: AtomicUsize,
    /// How long its last answer took, in milliseconds.
    took: AtomicU32,
}

const RESERVE: usize = 2 + OPERATORS.len();

impl Operators {
    /// Who a query to `asked` goes to, in waves, each asked at once: the one
    /// that works, then the others, then the reserve.
    fn waves<'a>(&self, asked: &'a [u8], works: usize) -> Vec<Vec<(usize, &'a [u8])>> {
        if !TUN_RESOLVERS.iter().any(|r| r.as_bytes() == asked) {
            return vec![vec![(0, asked)]];
        }
        let operators = OPERATORS.iter().map(|r| r.as_bytes());
        let all = (1..).zip(std::iter::once(asked).chain(operators));
        let reserve = (RESERVE, RESERVE_OPERATOR.as_bytes());
        let (first, others): (Vec<_>, Vec<_>) = all
            .chain(std::iter::once(reserve))
            .partition(|(at, _)| *at == works);
        let (last, others) = others.into_iter().partition(|(at, _)| *at == RESERVE);
        let mut waves = vec![first, others, last];
        waves.retain(|w| !w.is_empty());
        waves
    }

    fn patience(&self) -> Duration {
        let took = Duration::from_millis(self.took.load(Ordering::Relaxed).into());
        (took * 3).clamp(SILENCE_MIN, SILENCE_MAX)
    }

    /// Asks for the name in waves ([`Self::waves`]): the next one when every
    /// operator asked so far has refused or failed, or when they have been
    /// silent for longer than expected. The first answer about the name
    /// wins, and who gave it is asked alone from then on. Not after a
    /// SERVFAIL, which is about the one name (its zone's servers or
    /// signature are broken): others are asked for it, and that is all.
    ///
    /// With no answer about the name a refusal is the answer, for the
    /// caller's deadline too (`refusal`); with none at all, the last failure.
    async fn ask<'a, F, Fut, E>(
        &self,
        asked: &'a [u8],
        refusal: &mut Option<Vec<u8>>,
        ask: F,
    ) -> Result<Vec<u8>, Option<E>>
    where
        F: Fn(&'a [u8]) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        let works = self.works.load(Ordering::Relaxed);
        let mut waves = self.waves(asked, works).into_iter();
        let mut waiting = FuturesUnordered::new();
        let mut next_at = Instant::now();
        let mut failed = None;
        let mut broken_name = false;
        loop {
            if waiting.is_empty() || Instant::now() >= next_at {
                match waves.next() {
                    Some(wave) => {
                        next_at = Instant::now() + self.patience();
                        for (at, operator) in wave {
                            let (since, answer) = (Instant::now(), ask(operator));
                            waiting.push(async move { (at, answer.await, since.elapsed()) });
                        }
                    }
                    None if waiting.is_empty() => return refusal.take().ok_or(failed),
                    None => {}
                }
            }
            let got = tokio::select! {
                got = waiting.next() => got,
                () = tokio::time::sleep_until(next_at), if waves.len() > 0 => continue,
            };
            match got {
                Some((at, Ok(resp), took)) if !matches!(rcode(&resp), SERVFAIL | REFUSED) => {
                    if at != 0 && !broken_name {
                        self.found(works, at, took);
                    }
                    return Ok(resp);
                }
                Some((_, Ok(resp), _)) => {
                    broken_name |= rcode(&resp) == SERVFAIL;
                    refusal.get_or_insert(resp);
                }
                Some((_, Err(e), _)) => failed = Some(e),
                None => {}
            }
        }
    }

    /// The operator at `at` answered a query that began when the one at
    /// `was` was the one that works. Of queries that ran together the first
    /// to end decides.
    fn found(&self, was: usize, at: usize, took: Duration) {
        let order = Ordering::Relaxed;
        if was != at && self.works.compare_exchange(was, at, order, order).is_ok() {
            let name = match at {
                1 => "the tunnel's resolver",
                RESERVE => RESERVE_OPERATOR,
                _ => OPERATORS[at - 2],
            };
            crate::info!("dns over the stream: names are asked of {name}");
        }
        let took = u32::try_from(took.as_millis()).unwrap_or(u32::MAX);
        self.took.store(took, order);
    }
}

/// The name in a query's first question, without the trailing dot
/// (`dnsQuestionName`); `None` for a response or a message that does not
/// parse. As strict as `dnsmessage` (x/net v0.55.0, `Name.unpack` and
/// `Parser.Question`): no dot inside a label, at most 10 pointers, a name
/// under 254 bytes with its dots, and the type and class after it.
pub fn question_name(msg: &[u8]) -> Option<String> {
    if msg.len() < 12 || msg[2] & 0x80 != 0 || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    // A dot after every label, as dnsmessage holds it.
    let mut name: Vec<u8> = Vec::new();
    let mut at = 12;
    let mut after = None;
    let mut pointers = 0;
    loop {
        let c = *msg.get(at)?;
        at += 1;
        match c & 0xc0 {
            0x00 if c == 0 => break,
            0x00 => {
                let label = msg.get(at..at + usize::from(c))?;
                if label.contains(&b'.') || name.len() + label.len() >= 254 {
                    return None;
                }
                name.extend_from_slice(label);
                name.push(b'.');
                at += usize::from(c);
            }
            0xc0 => {
                let low = *msg.get(at)?;
                at += 1;
                after.get_or_insert(at);
                pointers += 1;
                if pointers > 10 {
                    return None;
                }
                at = usize::from(c & 0x3f) << 8 | usize::from(low);
            }
            _ => return None,
        }
    }
    let after = after.unwrap_or(at);
    msg.get(after..after + 4)?;
    name.pop();
    Some(String::from_utf8_lossy(&name).into_owned())
}

/// Truncates a response a `FWD_UDP` client cannot read whole to its header
/// and question with TC set, so the resolver asks again over TCP; `None`
/// when even that does not fit.
pub fn truncate_response(resp: &[u8], cap: usize) -> Option<Vec<u8>> {
    if resp.len() <= cap {
        return Some(resp.to_vec());
    }
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]);
    let mut at = 12;
    for _ in 0..qd {
        loop {
            let len = *resp.get(at)?;
            if len & 0xc0 == 0xc0 {
                at += 2;
                break;
            }
            at += 1 + usize::from(len);
            if len == 0 {
                break;
            }
        }
        at += 4;
    }
    if at > resp.len() || at > cap {
        return None;
    }
    let mut out = resp[..at].to_vec();
    out[2] |= 0x02;
    out[6..12].fill(0);
    Some(out)
}

/// Gives a slot back when the query ends.
struct Slot(Arc<Inner>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.dns_in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Inner {
    fn take_dns_slot(self: &Arc<Self>) -> Option<Slot> {
        if self.dns_in_flight.fetch_add(1, Ordering::Relaxed) >= MAX_IN_FLIGHT {
            self.dns_in_flight.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Slot(self.clone()))
    }

    /// `tryDNSOverStream`: false sends the query on to the lane.
    pub(crate) fn try_dns_over_stream(
        self: &Arc<Self>,
        reply: &Reply,
        dg: &Datagram<'_>,
        assoc: &CancellationToken,
    ) -> bool {
        if dg.port != DNS_PORT || dg.payload.is_empty() || dg.payload.len() > MAX_MESSAGE {
            return false;
        }
        let Some((session, sid)) = self.session() else {
            return false;
        };
        let Some(slot) = self.take_dns_slot() else {
            return false;
        };
        self.announce_dns_over_stream(&sid, &host_text(&dg.host));
        let query = dg.payload.to_vec();
        let host = dg.host.clone();
        let reply = reply.clone();
        let assoc = assoc.clone();
        let inner = self.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let mut refusal = None;
            let asked = inner.dns_operators.ask(&host, &mut refusal, |operator| {
                query_over_stream(&session, operator, &query)
            });
            let answer = tokio::select! {
                () = assoc.cancelled() => {
                    lost("dns over the stream", &"its association closed first");
                    return;
                }
                r = tokio::time::timeout(QUERY_DEADLINE, asked) => r,
            };
            // With no answer about the name, a refusal is the answer.
            match (answer, refusal) {
                (Ok(Ok(resp)), _) | (Err(_), Some(resp)) => {
                    deliver_dns(&reply, &Addr::parse(&host), &resp);
                }
                (Ok(Err(Some(e))), _) => lost("dns over the stream", &e),
                (Ok(Err(None)), _) => {}
                (Err(_), None) => lost("dns over the stream", &"no answer in 5 s"),
            }
        });
        true
    }

    /// `announceDNSOverStream`: once per session.
    fn announce_dns_over_stream(&self, sid: &str, resolver: &str) {
        let mut last = self
            .dns_announced
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *last != sid {
            sid.clone_into(&mut last);
            drop(last);
            crate::info!("dns over the stream: session={sid} resolver={resolver}:{DNS_PORT}");
        }
    }

    /// `tryDNSDirect`: a query for a direct name to the resolver ring.
    pub(crate) fn try_dns_direct(
        self: &Arc<Self>,
        reply: &Reply,
        dg: &Datagram<'_>,
        assoc: &CancellationToken,
    ) -> bool {
        if !crate::resolver::has_servers() {
            return false;
        }
        let Some(slot) = self.take_dns_slot() else {
            return false;
        };
        if !self.dns_direct_announced.swap(true, Ordering::Relaxed) {
            crate::info!("dns direct: queries for direct names go to the resolver ring");
        }
        let query = dg.payload.to_vec();
        let from = Addr::parse(&dg.host);
        let reply = reply.clone();
        let assoc = assoc.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let answer = tokio::select! {
                () = assoc.cancelled() => return,
                r = tokio::time::timeout(QUERY_DEADLINE, crate::resolver::exchange(&query)) => r,
            };
            match answer {
                Ok(Ok(resp)) => deliver_dns(&reply, &from, &resp),
                Ok(Err(e)) => lost("dns direct", &e),
                Err(_) => lost("dns direct", &"no answer in 5 s"),
            }
        });
        true
    }
}

/// One query to one resolver over a stream of its own.
async fn query_over_stream(
    session: &Session,
    resolver: &[u8],
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let mut stream: Stream = match session.open_stream().await {
        Ok(s) => s,
        Err(e) => return Err(format!("open failed: {e}")),
    };
    if let Err(e) = send_connect(&mut stream, resolver, DNS_PORT).await {
        return Err(e.to_string());
    }
    exchange_tcp(&mut stream, query)
        .await
        .map_err(|e| format!("sid={} {e}", stream.id()))
}

/// Return REFUSED locally. Echo a single uncompressed question only,
/// dropping EDNS and any other records. Never forward a blocked query.
pub(crate) fn refuse(reply: &Reply, dg: &Datagram<'_>) {
    if let Some(response) = refused_response(dg.payload) {
        deliver_dns(reply, &Addr::parse(&dg.host), &response);
    }
}

fn refused_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.get(4..6)? != [0, 1] {
        return None;
    }
    let mut at = 12;
    loop {
        let len = *query.get(at)?;
        if len > 63 {
            return None;
        }
        at += 1;
        if len == 0 {
            break;
        }
        at += usize::from(len);
    }
    let mut answer = query.get(..at + 4)?.to_vec();
    answer[2] = 0x80 | (query[2] & 0x79); // QR, original opcode and RD.
    answer[3] = 5; // REFUSED.
    answer[6..12].fill(0);
    Some(answer)
}

/// An answer back as if it came down the lane; cut to what a `FWD_UDP`
/// client reads.
fn deliver_dns(reply: &Reply, from: &Addr, resp: &[u8]) {
    match reply {
        Reply::Assoc { .. } => reply.deliver(from, DNS_PORT, resp),
        Reply::Fwd { to, .. } => {
            let named = if matches!(from, Addr::Domain(_)) {
                to
            } else {
                from
            };
            if let Some(cut) = truncate_response(resp, crate::udp::fwd_max_reply(named)) {
                reply.deliver(from, DNS_PORT, &cut);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str) -> Vec<u8> {
        crate::resolver::build_query(7, name, 1).unwrap()
    }

    #[test]
    fn a_refusal_keeps_the_question_and_omits_extra_records() {
        let mut q = query("Ads.Example");
        let end = q.len();
        q[11] = 1;
        q.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
        let response = refused_response(&q).unwrap();
        assert_eq!(&response[..2], &q[..2]);
        assert_eq!(&response[2..6], &[0x81, 5, 0, 1]);
        assert_eq!(&response[6..12], &[0; 6]);
        assert_eq!(&response[12..], &q[12..end]);
        assert!(refused_response(&q[..end - 1]).is_none());
        q[12] = 0xc0;
        assert!(refused_response(&q).is_none());
    }

    #[test]
    fn a_question_names_its_name() {
        assert_eq!(
            question_name(&query("Ya.Example.RU")).as_deref(),
            Some("Ya.Example.RU")
        );
        let mut resp = query("a.b");
        resp[2] |= 0x80;
        assert_eq!(question_name(&resp), None, "a response is not a query");
        assert_eq!(question_name(&[0; 5]), None);
    }

    #[test]
    fn a_question_parses_only_as_dnsmessage_parses_it() {
        let head = |rest: &[u8]| {
            let mut m = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            m.extend_from_slice(rest);
            m
        };
        assert_eq!(
            question_name(&head(b"\x03a.b\x00\x00\x01\x00\x01")),
            None,
            "a dot in a label"
        );
        let mut cut = query("a.b");
        cut.pop();
        assert_eq!(question_name(&cut), None, "no class after the name");
        assert_eq!(
            question_name(&head(b"\x00\x00\x01\x00\x01")).as_deref(),
            Some("")
        );
        // Labels of 63, 63, 63 and 61 make 253 bytes: the last that parses.
        let long = |last: usize| {
            let l = |c: char, n: usize| c.to_string().repeat(n);
            format!(
                "{}.{}.{}.{}",
                l('a', 63),
                l('b', 63),
                l('c', 63),
                l('d', last)
            )
        };
        assert_eq!(question_name(&query(&long(61))).map(|n| n.len()), Some(253));
        assert_eq!(question_name(&query(&long(62))), None);
        // A chain of pointers ending at "a": ten are followed, not eleven.
        let chain = |n: usize| {
            let mut rest = Vec::new();
            for k in 0..n {
                let to = u8::try_from(12 + 2 * (k + 1)).unwrap();
                rest.extend_from_slice(&[0xc0, to]);
            }
            rest.extend_from_slice(b"\x01a\x00\x00\x01\x00\x01");
            head(&rest)
        };
        assert_eq!(question_name(&chain(10)).as_deref(), Some("a"));
        assert_eq!(question_name(&chain(11)), None);
        assert_eq!(
            question_name(&head(b"\x40a\x00\x00\x01\x00\x01")),
            None,
            "a reserved prefix"
        );
    }

    #[test]
    fn a_large_answer_is_cut_to_its_question_with_tc() {
        let q = query("many.example");
        let mut resp = q.clone();
        resp[2] |= 0x80;
        resp[7] = 100;
        resp.extend(std::iter::repeat_n(0u8, 1600));
        let cut = truncate_response(&resp, 1493).unwrap();
        assert_eq!(cut.len(), q.len());
        assert_eq!(cut[2] & 0x02, 0x02);
        assert_eq!(&cut[6..12], &[0; 6]);
        assert_eq!(
            truncate_response(&q, 1493).unwrap(),
            q,
            "a small one is untouched"
        );
    }

    #[tokio::test]
    async fn a_tcp_exchange_is_length_prefixed() {
        crate::testing::bounded(async {
            let (mut a, mut b) = tokio::io::duplex(256);
            let srv = tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                b.read_exact(&mut hdr).await.unwrap();
                let mut q = vec![0u8; usize::from(u16::from_be_bytes(hdr))];
                b.read_exact(&mut q).await.unwrap();
                b.write_all(&[0, 3, b'a', b'n', b's']).await.unwrap();
                let mut second = [0u8; 3];
                b.read_exact(&mut second).await.unwrap();
                b.write_all(&[0, 0]).await.unwrap();
                q
            });
            assert_eq!(exchange_tcp(&mut a, b"qq").await.unwrap(), b"ans");
            // The second query goes out before the server task is awaited:
            // the server answers it only once it has read it.
            assert!(matches!(
                exchange_tcp(&mut a, b"q").await,
                Err(ExchangeError::Empty)
            ));
            assert_eq!(srv.await.unwrap(), b"qq");
        })
        .await;
    }

    /// An answer with code `rcode`, told apart by its first byte.
    fn answer(from: u8, rcode: u8) -> Vec<u8> {
        vec![from, 0, 0x81, rcode, 0, 1, 0, 0, 0, 0, 0, 0]
    }

    /// Asks for a name at `resolver`; `says` is what each operator answers
    /// and after how many milliseconds, `None` for silence. Returns the
    /// answer and who was asked, in order.
    async fn asked(
        operators: &Operators,
        resolver: &str,
        says: impl Fn(&str) -> Option<(u64, Result<Vec<u8>, String>)>,
    ) -> (Result<Vec<u8>, Option<String>>, Vec<String>) {
        let log = std::sync::Mutex::new(Vec::new());
        let got = operators
            .ask(resolver.as_bytes(), &mut None, |r| {
                let r = String::from_utf8(r.to_vec()).unwrap();
                let said = says(&r);
                log.lock().unwrap().push(r);
                async move {
                    let Some((ms, said)) = said else {
                        return std::future::pending().await;
                    };
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    said
                }
            })
            .await;
        (got, log.into_inner().unwrap())
    }

    const TUN: &str = TUN_RESOLVERS[0];
    const EVERYBODY: [&str; 4] = [TUN, "1.1.1.1", "8.8.8.8", "9.9.9.9"];

    /// Ghostlane issue #314: OpenDNS answers a French exit REFUSED, so on
    /// the iPhone every room there opened fixed addresses and no names.
    #[tokio::test(start_paused = true)]
    async fn the_first_operator_to_answer_is_the_one_asked_from_then_on() {
        let operators = Operators::default();
        let france = |r: &str| match r {
            "8.8.8.8" => Some((40, Ok(answer(8, 0)))),
            "9.9.9.9" => None,
            "1.1.1.1" => Some((60, Ok(answer(1, 0)))),
            _ => Some((5, Ok(answer(0, REFUSED)))),
        };
        let start = Instant::now();
        let (got, who) = asked(&operators, TUN, france).await;
        assert_eq!(got.unwrap(), answer(8, 0));
        assert_eq!(who, EVERYBODY);
        assert_eq!(start.elapsed().as_millis(), 40, "nobody is waited out");
        // The tunnel's other address is answered by the same operator.
        for resolver in TUN_RESOLVERS {
            let (got, who) = asked(&operators, resolver, france).await;
            assert_eq!(got.unwrap(), answer(8, 0));
            assert_eq!(who, ["8.8.8.8"]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn when_the_one_that_works_stops_the_others_are_asked_at_once() {
        for (stops, waited) in [
            (Some((10, Ok(answer(8, REFUSED)))), 10),
            (Some((10, Err("reset".to_owned()))), 10),
            (None, 700),
        ] {
            let operators = Operators::default();
            operators.found(0, 3, Duration::from_millis(40));
            let start = Instant::now();
            let (got, who) = asked(&operators, TUN, |r| match r {
                "8.8.8.8" => stops.clone(),
                "9.9.9.9" => Some((30, Ok(answer(9, 0)))),
                _ => Some((50, Ok(answer(1, 0)))),
            })
            .await;
            assert_eq!(got.unwrap(), answer(9, 0));
            assert_eq!(who, ["8.8.8.8", TUN, "1.1.1.1", "9.9.9.9"]);
            assert_eq!(start.elapsed().as_millis(), waited + 30);
            let (_, who) = asked(&operators, TUN, |_| Some((1, Ok(answer(9, 0))))).await;
            assert_eq!(who, ["9.9.9.9"]);
        }
    }

    /// In a room where every answer takes long, that is no silence.
    #[tokio::test(start_paused = true)]
    async fn a_slow_room_does_not_ask_everybody_every_time() {
        let operators = Operators::default();
        let slow = |_: &str| Some((600, Ok(answer(0, 0))));
        asked(&operators, TUN, slow).await.0.unwrap();
        let (_, who) = asked(&operators, TUN, |_| Some((1500, Ok(answer(0, 0))))).await;
        assert_eq!(who, [TUN]);
        assert_eq!(operators.patience(), SILENCE_MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn the_reserve_is_asked_only_when_nobody_else_answers() {
        for (others, waited) in [(Some((10, Ok(answer(0, REFUSED)))), 10), (None, 700)] {
            let operators = Operators::default();
            let start = Instant::now();
            let (got, who) = asked(&operators, TUN, |r| {
                if r == RESERVE_OPERATOR {
                    return Some((30, Ok(answer(7, 0))));
                }
                others.clone()
            })
            .await;
            assert_eq!(got.unwrap(), answer(7, 0));
            assert_eq!(who[..4], EVERYBODY);
            assert_eq!(who[4..], [RESERVE_OPERATOR]);
            assert_eq!(start.elapsed().as_millis(), waited + 30);
            let (_, who) = asked(&operators, TUN, |_| Some((1, Ok(answer(7, 0))))).await;
            assert_eq!(who, [RESERVE_OPERATOR]);
        }
    }

    /// One name with a broken zone does not send everybody's lookups to
    /// another operator.
    #[tokio::test(start_paused = true)]
    async fn a_broken_name_is_asked_of_others_and_moves_nothing() {
        let operators = Operators::default();
        operators.found(0, 2, Duration::from_millis(40));
        let (got, who) = asked(&operators, TUN, |r| {
            let code = if r == RESERVE_OPERATOR { 0 } else { SERVFAIL };
            Some((1, Ok(answer(7, code))))
        })
        .await;
        assert_eq!(got.unwrap(), answer(7, 0));
        assert_eq!(
            who,
            ["1.1.1.1", TUN, "8.8.8.8", "9.9.9.9", RESERVE_OPERATOR]
        );
        assert_eq!(operators.works.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn with_no_answer_about_the_name_a_refusal_or_the_failure_is_told() {
        let operators = Operators::default();
        let (got, who) = asked(&operators, TUN, |r| {
            Some(if r == "8.8.8.8" {
                (1, Err("reset".into()))
            } else {
                (1, Ok(answer(0, REFUSED)))
            })
        })
        .await;
        assert_eq!(got.unwrap(), answer(0, REFUSED));
        assert_eq!(who.len(), 5);
        let (got, _) = asked(&operators, TUN, |_| Some((1, Err("reset".into())))).await;
        assert_eq!(got.unwrap_err().as_deref(), Some("reset"));
        // The rest silent: the refusal is there for the deadline.
        let mut refusal = None;
        let asked = operators.ask(TUN.as_bytes(), &mut refusal, |r| async move {
            if r != TUN.as_bytes() {
                std::future::pending::<()>().await;
            }
            Ok::<_, String>(answer(0, REFUSED))
        });
        assert!(tokio::time::timeout(QUERY_DEADLINE, asked).await.is_err());
        assert_eq!(refusal, Some(answer(0, REFUSED)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_resolver_somebody_chose_answers_for_itself() {
        let operators = Operators::default();
        operators.found(0, 3, Duration::from_millis(40));
        for chosen in ["10.0.0.53", "9.9.9.9", "dns.example"] {
            let (got, who) = asked(&operators, chosen, |_| Some((1, Ok(answer(0, REFUSED))))).await;
            assert_eq!(got.unwrap(), answer(0, REFUSED));
            assert_eq!(who, [chosen]);
        }
        let (got, _) = asked(&operators, "10.0.0.53", |_| Some((1, Ok(answer(0, 0))))).await;
        assert_eq!(got.unwrap(), answer(0, 0));
        assert_eq!(operators.works.load(Ordering::Relaxed), 3);
    }
}
