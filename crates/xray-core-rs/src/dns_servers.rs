//! The servers a DNS outbound asks itself when it is given more than one
//! (`rewriteFallbacks`), and which of them it asks first.
//!
//! It is neither a rotation nor a walk down the list. Every query goes to
//! the preferred server, at first `rewriteAddress`, and to that one alone
//! while it answers. When it refuses to look an address up, fails, or has
//! said nothing for [`SLOW_ANSWER`], the same query goes to all the others
//! too, [`HEAD_START`] apart in their order, and the first that looks the
//! name up answers it. That one is preferred from then on, unless the first
//! was merely slow with this name or could not look up just this one
//! (SERVFAIL). NXDOMAIN is an answer. With nobody to do better, what the
//! preferred server said stands.
//!
//! The others are not asked from the start: a query that leaves for several
//! operators at once is seen by the network and tells this client from
//! others. The rooms' resolver (`olc-net`) chooses the same way.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{sleep, timeout_at, Instant};
use xray_transport::SocketProtector;

use crate::dns::{exchange_freedom_udp, is_forbidden_dns_server};
use crate::dns_outbound::parse_dns_query_prefix;

/// How long the preferred server is waited for before the others are asked
/// beside it.
const SLOW_ANSWER: Duration = Duration::from_millis(400);
/// How much later than the one before it in the list each other is asked.
const HEAD_START: Duration = Duration::from_millis(50);
/// One query's wait, whoever answers it.
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_REFUSED: u8 = 5;

/// A DNS outbound's servers, `rewriteAddress` first. At least two.
#[derive(Debug)]
pub(crate) struct DnsServers {
    servers: Box<[SocketAddr]>,
    preferred: AtomicUsize,
    /// Whether the preferred server has ever answered.
    proven: AtomicBool,
}

/// One server's end of a query: which one, and what it said.
type Said = (usize, io::Result<Vec<u8>>);

impl DnsServers {
    /// The servers at `first` and `others`, repeats dropped; `None` when
    /// nobody is behind the first.
    pub(crate) fn new(
        first: SocketAddr,
        others: impl IntoIterator<Item = SocketAddr>,
    ) -> Option<Self> {
        let mut servers = vec![canonical(first)];
        for other in others.into_iter().map(canonical) {
            if !servers.contains(&other) {
                servers.push(other);
            }
        }
        (servers.len() > 1).then(|| Self {
            servers: servers.into(),
            preferred: AtomicUsize::new(0),
            proven: AtomicBool::new(false),
        })
    }

    /// The server asked first.
    pub(crate) fn preferred(&self) -> SocketAddr {
        self.servers[self.preferred_index()]
    }

    fn preferred_index(&self) -> usize {
        self.preferred.load(Ordering::Relaxed) % self.servers.len()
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

    /// Asks `query` over UDP. Each socket is opened under a guard `admit`
    /// gives; with none left the preferred server is an error, and the
    /// others are the ones already asked.
    pub(crate) async fn exchange<G, F>(
        self: &Arc<Self>,
        query: &[u8],
        forbidden: &[SocketAddr],
        protector: Option<Arc<dyn SocketProtector>>,
        admit: F,
    ) -> io::Result<Vec<u8>>
    where
        G: Send + 'static,
        F: Fn() -> io::Result<G>,
    {
        let own_at = self.preferred_index();
        if is_forbidden_dns_server(self.servers[own_at], forbidden) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct DNS target resolves to a runtime-local address",
            ));
        }
        let end = Instant::now() + QUERY_TIMEOUT;
        let query: Arc<[u8]> = query.into();
        let ask = |at: usize, guard: G, after: Duration| {
            let (server, query, protector) = (self.servers[at], query.clone(), protector.clone());
            async move {
                let _guard = guard;
                if !after.is_zero() {
                    sleep(after).await;
                }
                let exchange = exchange_freedom_udp(server, &query, protector.as_deref(), false);
                let said = timeout_at(end, exchange)
                    .await
                    .unwrap_or_else(|_| Err(silence()));
                (at, said)
            }
        };

        let mut own: JoinSet<Said> = JoinSet::new();
        own.spawn(ask(own_at, admit()?, Duration::ZERO));
        let mut others: JoinSet<Said> = JoinSet::new();
        let mut kept: io::Result<Vec<u8>> = Err(silence());
        let slow = sleep(SLOW_ANSWER);
        tokio::pin!(slow);
        let mut asked_others = false;
        loop {
            let ask_others = tokio::select! {
                Some(done) = own.join_next() => {
                    if let Ok((_, said)) = done {
                        if said.as_ref().is_ok_and(|answer| looked_up(&query, answer)) {
                            self.prefer(own_at, own_at);
                            return said;
                        }
                        kept = said;
                    }
                    true
                }
                Some(done) = others.join_next() => {
                    if let Ok((from, Ok(answer))) = done {
                        if !matches!(rcode(&answer), Some(RCODE_SERVFAIL | RCODE_REFUSED)) {
                            self.judge(own_at, from, own, &kept);
                            return Ok(answer);
                        }
                    }
                    false
                }
                () = &mut slow, if !asked_others => true,
                else => return kept,
            };
            if ask_others && !asked_others {
                asked_others = true;
                let count = self.servers.len();
                let mut after = Duration::ZERO;
                for at in (1..count).map(|step| (own_at + step) % count) {
                    if is_forbidden_dns_server(self.servers[at], forbidden) {
                        continue;
                    }
                    let Ok(guard) = admit() else { break };
                    others.spawn(ask(at, guard, after));
                    after += HEAD_START;
                }
            }
        }
    }

    /// The server at `from` answered in place of the preferred one at
    /// `own_at`, which said `kept` or is still in `own`. It is preferred now
    /// if that one has refused or failed, or never answered anything, and
    /// when that one says nothing to the end of its time. A server that was
    /// only slow, or could not look up just this name, stays.
    fn judge(
        self: &Arc<Self>,
        own_at: usize,
        from: usize,
        mut own: JoinSet<Said>,
        kept: &io::Result<Vec<u8>>,
    ) {
        if own.is_empty() {
            if !kept
                .as_ref()
                .is_ok_and(|answer| rcode(answer) == Some(RCODE_SERVFAIL))
            {
                self.prefer(own_at, from);
            }
            return;
        }
        if !self.proven.load(Ordering::Relaxed) {
            return self.prefer(own_at, from);
        }
        let servers = Arc::clone(self);
        tokio::spawn(async move {
            if !matches!(own.join_next().await, Some(Ok((_, Ok(_))))) {
                servers.prefer(own_at, from);
            }
        });
    }
}

/// Whether `answer` is one about the name. A server that refuses another
/// type than an address (HTTPS, ANY) has still looked names up, and its
/// refusal stands.
fn looked_up(query: &[u8], answer: &[u8]) -> bool {
    !matches!(rcode(answer), Some(RCODE_SERVFAIL | RCODE_REFUSED)) || !asks_address(query)
}

fn asks_address(query: &[u8]) -> bool {
    parse_dns_query_prefix(query).is_ok_and(|parsed| matches!(parsed.qtype(), TYPE_A | TYPE_AAAA))
}

fn rcode(answer: &[u8]) -> Option<u8> {
    answer.get(3).map(|flags| flags & 0x0f)
}

fn canonical(server: SocketAddr) -> SocketAddr {
    match server.ip() {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map_or(server, |ip| SocketAddr::new(IpAddr::V4(ip), server.port())),
        IpAddr::V4(_) => server,
    }
}

fn silence() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "direct DNS exchange timed out")
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::net::UdpSocket;

    use super::*;

    /// What a DNS server on loopback does with a query.
    #[derive(Clone, Copy)]
    enum Fake {
        /// Answers with this response code.
        Says(u8),
        /// Answers with this response code after a while.
        Slow(Duration, u8),
        Silent,
    }

    struct FakeDns {
        addr: SocketAddr,
        asked: Arc<AtomicUsize>,
        mode: Arc<std::sync::Mutex<Fake>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl FakeDns {
        async fn start(mode: Fake) -> Self {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind a DNS server");
            let addr = socket.local_addr().expect("its address");
            let asked = Arc::new(AtomicUsize::new(0));
            let mode = Arc::new(std::sync::Mutex::new(mode));
            let (count, does) = (Arc::clone(&asked), Arc::clone(&mode));
            let task = tokio::spawn(async move {
                let mut buffer = [0_u8; 512];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    count.fetch_add(1, Ordering::SeqCst);
                    let now = *does.lock().expect("the server's mode");
                    let code = match now {
                        Fake::Silent => continue,
                        Fake::Says(code) => code,
                        Fake::Slow(by, code) => {
                            sleep(by).await;
                            code
                        }
                    };
                    let mut answer = buffer[..len].to_vec();
                    answer[2] |= 0x80;
                    answer[3] = 0x80 | code;
                    // Who answered, where a reader of the header does not look.
                    answer.extend_from_slice(&addr.port().to_be_bytes());
                    let _ = socket.send_to(&answer, from).await;
                }
            });
            Self {
                addr,
                asked,
                mode,
                task,
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }

        fn now(&self, mode: Fake) {
            *self.mode.lock().expect("the server's mode") = mode;
        }
    }

    impl Drop for FakeDns {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    const OK: Fake = Fake::Says(0);
    const NXDOMAIN: Fake = Fake::Says(3);
    const REFUSED: Fake = Fake::Says(RCODE_REFUSED);
    const SERVFAIL: Fake = Fake::Says(RCODE_SERVFAIL);

    fn servers(of: &[&FakeDns]) -> Arc<DnsServers> {
        let mut all = of.iter().map(|server| server.addr);
        let first = all.next().expect("a first server");
        Arc::new(DnsServers::new(first, all).expect("somebody behind the first"))
    }

    fn query(qtype: u16) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x04bank\x04test\x00");
        query.extend_from_slice(&qtype.to_be_bytes());
        query.extend_from_slice(&[0, 1]);
        query
    }

    async fn ask(servers: &Arc<DnsServers>, qtype: u16) -> io::Result<Vec<u8>> {
        servers.exchange(&query(qtype), &[], None, || Ok(())).await
    }

    /// The server an answer came from.
    fn by(answer: io::Result<Vec<u8>>) -> u16 {
        let answer = answer.expect("an answer");
        let port = answer[answer.len() - 2..].try_into().expect("two bytes");
        u16::from_be_bytes(port)
    }

    #[tokio::test]
    async fn a_server_that_answers_is_asked_alone() {
        for mode in [OK, NXDOMAIN] {
            let (own, other) = (FakeDns::start(mode).await, FakeDns::start(OK).await);
            let ring = servers(&[&own, &other]);
            for _ in 0..3 {
                assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
            }
            assert_eq!((own.asked(), other.asked()), (3, 0));
        }
    }

    #[tokio::test]
    async fn a_refusing_server_gives_way_to_the_one_that_answers() {
        let own = FakeDns::start(REFUSED).await;
        let silent = FakeDns::start(Fake::Silent).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &silent, &other]);
        let start = Instant::now();
        assert_eq!(by(ask(&ring, TYPE_A).await), other.addr.port());
        assert!(start.elapsed() < SLOW_ANSWER, "{:?}", start.elapsed());
        assert_eq!(ring.preferred(), other.addr);
        assert_eq!(by(ask(&ring, TYPE_AAAA).await), other.addr.port());
        assert_eq!(
            (own.asked(), silent.asked(), other.asked()),
            (1, 1, 2),
            "the one that answered is asked alone from then on"
        );
    }

    /// The network's server is gone: with it goes what the names past the
    /// tunnel had, and here the first query already finds another.
    #[tokio::test]
    async fn a_silent_server_gives_way_within_one_query() {
        let own = FakeDns::start(Fake::Silent).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &other]);
        let start = Instant::now();
        assert_eq!(by(ask(&ring, TYPE_A).await), other.addr.port());
        assert!(start.elapsed() < QUERY_TIMEOUT, "{:?}", start.elapsed());
        assert_eq!(ring.preferred(), other.addr);
        assert_eq!(by(ask(&ring, TYPE_A).await), other.addr.port());
        assert_eq!((own.asked(), other.asked()), (1, 2));
    }

    #[tokio::test]
    async fn a_server_that_goes_silent_later_gives_way_too() {
        let own = FakeDns::start(OK).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &other]);
        assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
        own.now(Fake::Silent);
        assert_eq!(by(ask(&ring, TYPE_A).await), other.addr.port());
        assert_eq!(ring.preferred(), own.addr, "it may only be slow");
        let deadline = Instant::now() + QUERY_TIMEOUT * 2;
        while ring.preferred() == own.addr && Instant::now() < deadline {
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(ring.preferred(), other.addr, "it was not");
    }

    #[tokio::test]
    async fn a_server_that_was_only_slow_stays() {
        let own = FakeDns::start(OK).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &other]);
        assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
        own.now(Fake::Slow(SLOW_ANSWER * 2, 0));
        assert_eq!(by(ask(&ring, TYPE_A).await), other.addr.port());
        sleep(QUERY_TIMEOUT).await;
        assert_eq!(ring.preferred(), own.addr);
    }

    /// A name one server cannot look up (a broken signature, say) is looked
    /// up by another, and says nothing about the names after it.
    #[tokio::test]
    async fn a_failed_lookup_is_answered_by_another_and_moves_nothing() {
        let own = FakeDns::start(SERVFAIL).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &other]);
        assert_eq!(by(ask(&ring, TYPE_A).await), other.addr.port());
        assert_eq!(ring.preferred(), own.addr);
        own.now(OK);
        assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
    }

    #[tokio::test]
    async fn with_nobody_better_the_first_servers_word_stands() {
        let own = FakeDns::start(REFUSED).await;
        let other = FakeDns::start(SERVFAIL).await;
        let ring = servers(&[&own, &other]);
        assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
        assert_eq!(ring.preferred(), own.addr);
        assert_eq!((own.asked(), other.asked()), (1, 1));
        // A refusal of another type than an address asks nobody else.
        assert_eq!(by(ask(&ring, 65).await), own.addr.port());
        assert_eq!((own.asked(), other.asked()), (2, 1));
        own.now(Fake::Silent);
        other.now(Fake::Silent);
        let start = Instant::now();
        let error = ask(&ring, TYPE_A).await.expect_err("nobody answers");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < QUERY_TIMEOUT * 2, "{:?}", start.elapsed());
    }

    #[tokio::test]
    async fn a_forbidden_server_is_never_asked() {
        let own = FakeDns::start(REFUSED).await;
        let forbidden = FakeDns::start(OK).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &forbidden, &other]);
        let answer = ring
            .exchange(&query(TYPE_A), &[forbidden.addr], None, || Ok(()))
            .await;
        assert_eq!(by(answer), other.addr.port());
        let error = ring
            .exchange(&query(TYPE_A), &[other.addr], None, || Ok(()))
            .await
            .expect_err("the preferred server is the runtime's own");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(forbidden.asked(), 0);
    }

    /// Every socket is paid for: with one permit left the others are not
    /// asked, and with none nobody is.
    #[tokio::test]
    async fn the_socket_budget_bounds_the_race() {
        let own = FakeDns::start(REFUSED).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &other]);
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let admit = || {
            Arc::clone(&permits)
                .try_acquire_owned()
                .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))
        };
        // The first server's own permit is back once it has answered.
        let answer = ring.exchange(&query(TYPE_A), &[], None, admit).await;
        assert_eq!(by(answer), other.addr.port());
        let _held = Arc::clone(&permits)
            .acquire_owned()
            .await
            .expect("the permit");
        let error = ring
            .exchange(&query(TYPE_A), &[], None, admit)
            .await
            .expect_err("no permit");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!((own.asked(), other.asked()), (1, 1));
    }

    #[test]
    fn repeats_are_dropped_and_one_server_needs_no_choice() {
        let first: SocketAddr = "77.88.8.8:53".parse().expect("an address");
        let mapped: SocketAddr = "[::ffff:77.88.8.8]:53".parse().expect("an address");
        assert!(DnsServers::new(first, []).is_none());
        assert!(DnsServers::new(first, [first, mapped]).is_none());
        let other: SocketAddr = "9.9.9.9:53".parse().expect("an address");
        let ring = DnsServers::new(mapped, [first, other, other]).expect("two servers");
        assert_eq!(*ring.servers, [first, other]);
    }
}
