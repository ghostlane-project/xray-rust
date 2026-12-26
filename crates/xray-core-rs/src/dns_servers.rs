//! The servers a DNS outbound asks itself when it is given more than one
//! (`rewriteFallbacks`), and who of them is asked when.
//!
//! The first, `rewriteAddress`, is the network's own. Only it knows the
//! names of an office or a home, so every query goes to it, and what it says
//! of a name stands. The others answer where it does not: they are asked
//! once it refuses or fails to look an address up, or lets [`SLOW_ANSWER`]
//! pass, one after another from the one that helped last on. Records from
//! any of them answer the query at once. That there is no such name is
//! believed of them only when the first has failed, or has had [`OWN_NAME`]
//! to know better.
//!
//! A first server somebody else had to answer for is late, and the next
//! query goes to the last helper along with it: a network whose server is
//! gone costs one slow lookup and not all of them. It is asked alone again
//! once it answers in time.
//!
//! The others are not asked from the start: a query that leaves for several
//! operators at once is seen by the network and tells this client from
//! others.
//!
//! A query has one socket for all the servers of an address family, so one
//! that says nothing takes no more of the core's DNS socket budget than one
//! that answers.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{sleep_until, timeout_at, Instant};
use xray_transport::{protect_udp_socket, SocketProtector};

use crate::dns::{
    direct_dns_response_matches_query, is_forbidden_dns_server, MAX_DNS_WIRE_MESSAGE_SIZE,
};
use crate::dns_outbound::parse_dns_query_prefix;

/// How long the first server is asked alone.
const SLOW_ANSWER: Duration = Duration::from_millis(400);
/// The longest it is, on a link whose answers take their time.
const SLOWEST_ANSWER: Duration = Duration::from_millis(800);
/// How much later than the one before it each of the others is asked.
const HEAD_START: Duration = Duration::from_millis(50);
/// The same behind the one that helped last.
const HELPER_HEAD_START: Duration = Duration::from_millis(200);
/// How long the first server has for a name the others do not know.
const OWN_NAME: Duration = Duration::from_secs(1);
/// How long the others have once the first server has failed.
const OTHERS_ALONE: Duration = Duration::from_secs(1);
/// One query's wait, whoever answers it.
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// How many datagrams that answer nothing a query reads past.
const MAX_STRAYS: usize = 64;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;

/// A DNS outbound's servers, `rewriteAddress` first. At least two.
#[derive(Debug)]
pub(crate) struct DnsServers {
    servers: Box<[SocketAddr]>,
    standing: Mutex<Standing>,
}

/// What the queries so far have shown of the servers.
#[derive(Debug, Default)]
struct Standing {
    /// Somebody else answered in the first server's place, and it has not
    /// answered in time since.
    late: bool,
    /// Until when a query that has its answer still listens for the late
    /// server.
    listens: Option<Instant>,
    /// How long the first server takes.
    pace: Option<Duration>,
    /// Who answered last in its place.
    helper: Option<usize>,
}

impl Standing {
    /// How long the first server's answer is in time.
    fn patience(&self) -> Duration {
        self.pace.map_or(SLOW_ANSWER, |pace| {
            (pace * 2).clamp(SLOW_ANSWER, SLOWEST_ANSWER)
        })
    }

    /// The first server answered in `took`.
    fn answered(&mut self, took: Duration) {
        self.late = false;
        self.listens = None;
        self.pace = Some(self.pace.map_or(took, |pace| (pace + took) / 2));
    }

    /// The server at `helper` answered in place of the first, which has said
    /// nothing since `asked`. Until when the query is to listen on for it:
    /// one that was late before may be in time again, and one query at a time
    /// finds out.
    fn passed_by(&mut self, helper: usize, asked: Instant) -> Option<Instant> {
        self.helper = Some(helper);
        if !std::mem::replace(&mut self.late, true) {
            return None;
        }
        let (now, until) = (Instant::now(), asked + self.patience());
        if until <= now || self.listens.is_some_and(|other| other > now) {
            return None;
        }
        self.listens = Some(until);
        self.listens
    }
}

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
            standing: Mutex::default(),
        })
    }

    /// The server asked where only one can be, over TCP: the first, or while
    /// it is late the last helper.
    pub(crate) fn preferred(&self) -> SocketAddr {
        let standing = self.standing();
        self.servers[standing.helper.filter(|_| standing.late).unwrap_or(0)]
    }

    fn standing(&self) -> MutexGuard<'_, Standing> {
        self.standing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks `query` over UDP. Each socket is opened under a guard `admit`
    /// gives: with none left at the start the query is an error, and later
    /// the servers that need another socket are passed over.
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
        let first = self.servers[0];
        if is_forbidden_dns_server(first, forbidden) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct DNS target resolves to a runtime-local address",
            ));
        }
        let protector = protector.as_deref();
        let asked = Instant::now();
        let mut end = asked + QUERY_TIMEOUT;
        let (late, patience, helper) = {
            let standing = self.standing();
            (standing.late, standing.patience(), standing.helper)
        };
        let mut others: Vec<usize> = (1..self.servers.len())
            .filter(|at| !is_forbidden_dns_server(self.servers[*at], forbidden))
            .collect();
        others.sort_by_key(|at| Some(*at) != helper);
        let mut others = VecDeque::from(others);

        let mut lines = Lines::new();
        let mut buffer = vec![0_u8; MAX_DNS_WIRE_MESSAGE_SIZE];
        // Who has been asked and has said nothing yet.
        let mut silent = Vec::with_capacity(self.servers.len());
        // What came of the first server when it was no answer.
        let sent = lines.ask(first, query, protector, &admit).await;
        let mut failed: Option<io::Result<Vec<u8>>> = sent.err().map(Err);
        let mut next = asked;
        if failed.is_none() {
            silent.push(0);
            if !late {
                next += patience;
            }
        }
        // Who does not know the name, and the answer that says so.
        let mut unknown: Option<(usize, Vec<u8>)> = None;
        let mut again = !late;
        let mut strays = 0;

        let (helper, answer) = loop {
            let now = Instant::now();
            if next <= now && !others.is_empty() {
                if std::mem::take(&mut again) && failed.is_none() {
                    // What it was asked first may have been lost.
                    let _ = lines.ask(first, query, protector, &admit).await;
                }
                while let Some(at) = others.pop_front() {
                    let sent = lines.ask(self.servers[at], query, protector, &admit).await;
                    if sent.is_ok() {
                        silent.push(at);
                        let helped = Some(at) == helper;
                        next = now
                            + if helped {
                                HELPER_HEAD_START
                            } else {
                                HEAD_START
                            };
                        break;
                    }
                }
            }
            let own_name = asked + OWN_NAME;
            if failed.is_some() || own_name <= now {
                if let Some(said) = unknown.take() {
                    break said;
                }
            }
            if end <= now || (silent.is_empty() && others.is_empty()) {
                return failed.unwrap_or_else(|| Err(silence()));
            }
            let mut wake = end;
            if !others.is_empty() {
                wake = wake.min(next);
            }
            if unknown.is_some() {
                wake = wake.min(own_name);
            }

            let received = tokio::select! {
                biased;
                received = receive(lines.sockets(), &mut buffer) => received,
                () = sleep_until(wake) => continue,
            };
            let said = received.and_then(|(len, from)| {
                let answer = &buffer[..len];
                let place = silent
                    .iter()
                    .position(|at| is(self.servers[*at], from))
                    .filter(|_| direct_dns_response_matches_query(query, answer))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many unrelated DNS UDP responses",
                        )
                    })?;
                Ok((silent.swap_remove(place), answer))
            });
            let (at, answer) = match said {
                Ok(said) => said,
                Err(error) => {
                    strays += 1;
                    if strays > MAX_STRAYS {
                        return Err(error);
                    }
                    tokio::task::yield_now().await;
                    continue;
                }
            };
            if at == 0 {
                if looked_up(query, answer) {
                    self.standing().answered(asked.elapsed());
                    return Ok(answer.to_vec());
                }
                failed = Some(Ok(answer.to_vec()));
                let now = Instant::now();
                next = next.min(now);
                end = end.min(now + OTHERS_ALONE);
                continue;
            }
            match Word::of(query, answer) {
                Word::Answer => break (at, answer.to_vec()),
                Word::Unknown => {
                    unknown.get_or_insert_with(|| (at, answer.to_vec()));
                }
                Word::Failure => {}
            }
        };

        if failed.is_some() {
            self.standing().helper = Some(helper);
            return Ok(answer);
        }
        let listens = self.standing().passed_by(helper, asked);
        if let Some(until) = listens {
            let (servers, query) = (Arc::clone(self), query.to_vec());
            tokio::spawn(async move {
                let heard = servers.hears(lines.sockets(), &mut buffer, &query);
                if timeout_at(until, heard).await == Ok(true) {
                    servers.standing().answered(asked.elapsed());
                }
            });
        }
        Ok(answer)
    }

    /// Waits for the first server's word on a query somebody else has
    /// answered: whether it answers too.
    async fn hears(
        &self,
        sockets: [Option<&UdpSocket>; 2],
        buffer: &mut [u8],
        query: &[u8],
    ) -> bool {
        for _ in 0..MAX_STRAYS {
            if let Ok((len, from)) = receive(sockets, buffer).await {
                let answer = &buffer[..len];
                if is(self.servers[0], from) && direct_dns_response_matches_query(query, answer) {
                    return looked_up(query, answer);
                }
            }
            tokio::task::yield_now().await;
        }
        false
    }
}

/// A query's sockets, one for each address family it has a server in, each
/// with the guard it was opened under.
struct Lines<G> {
    v4: Option<(UdpSocket, G)>,
    v6: Option<(UdpSocket, G)>,
}

impl<G> Lines<G> {
    fn new() -> Self {
        Self { v4: None, v6: None }
    }

    fn sockets(&self) -> [Option<&UdpSocket>; 2] {
        [&self.v4, &self.v6].map(|line| line.as_ref().map(|(socket, _)| socket))
    }

    /// Sends `query` to `server`, over a socket opened for it if it is the
    /// first of its address family.
    async fn ask(
        &mut self,
        server: SocketAddr,
        query: &[u8],
        protector: Option<&dyn SocketProtector>,
        admit: &impl Fn() -> io::Result<G>,
    ) -> io::Result<()> {
        let (line, any): (_, IpAddr) = match server {
            SocketAddr::V4(_) => (&mut self.v4, Ipv4Addr::UNSPECIFIED.into()),
            SocketAddr::V6(_) => (&mut self.v6, Ipv6Addr::UNSPECIFIED.into()),
        };
        if line.is_none() {
            let guard = admit()?;
            let socket = UdpSocket::bind((any, 0)).await?;
            protect_udp_socket(&socket, protector).map_err(io::Error::other)?;
            *line = Some((socket, guard));
        }
        if let Some((socket, _)) = line {
            if socket.send_to(query, server).await? != query.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short dns udp write",
                ));
            }
        }
        Ok(())
    }
}

/// One datagram from whichever of `sockets` has one.
async fn receive(
    sockets: [Option<&UdpSocket>; 2],
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    async fn ready(socket: Option<&UdpSocket>) -> io::Result<&UdpSocket> {
        match socket {
            Some(socket) => socket.readable().await.map(|()| socket),
            None => std::future::pending().await,
        }
    }
    loop {
        let socket = tokio::select! {
            socket = ready(sockets[0]) => socket?,
            socket = ready(sockets[1]) => socket?,
        };
        match socket.try_recv_from(buffer) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            received => return received,
        }
    }
}

/// What another server's answer is worth in place of the first's.
enum Word {
    /// Records, or that a name has none of another type than an address:
    /// most names have no IPv6 one.
    Answer,
    /// No such name, or a name with no address: it may be the network's own.
    Unknown,
    Failure,
}

impl Word {
    fn of(query: &[u8], answer: &[u8]) -> Self {
        let truncated = answer[2] & 0x02 != 0;
        let records = answer[6..8] != [0, 0];
        match rcode(answer) {
            0 if truncated || records || !asks(query, &[TYPE_A]) => Self::Answer,
            0 | RCODE_NXDOMAIN => Self::Unknown,
            _ => Self::Failure,
        }
    }
}

/// Whether the first server's `answer` is one about the name. A server that
/// refuses another type than an address (HTTPS, ANY) has still looked names
/// up, and its refusal stands.
fn looked_up(query: &[u8], answer: &[u8]) -> bool {
    !matches!(rcode(answer), RCODE_SERVFAIL | RCODE_REFUSED) || !asks(query, &[TYPE_A, TYPE_AAAA])
}

fn asks(query: &[u8], types: &[u16]) -> bool {
    parse_dns_query_prefix(query).is_ok_and(|parsed| types.contains(&parsed.qtype()))
}

/// The response code of an answer to a query, which has a whole header.
fn rcode(answer: &[u8]) -> u8 {
    answer[3] & 0x0f
}

fn is(server: SocketAddr, from: SocketAddr) -> bool {
    (server.ip(), server.port()) == (from.ip(), from.port())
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::{OwnedSemaphorePermit, Semaphore};
    use tokio::time::sleep;

    use super::*;

    /// What a DNS server on loopback does with a query.
    #[derive(Clone, Copy)]
    enum Fake {
        Silent,
        /// Answers after a while: a response code and a number of records.
        Says(Duration, u8, u8),
    }

    impl Fake {
        const fn after(self, millis: u64) -> Self {
            match self {
                Self::Says(_, code, records) => {
                    Self::Says(Duration::from_millis(millis), code, records)
                }
                Self::Silent => self,
            }
        }
    }

    const OK: Fake = Fake::Says(Duration::ZERO, 0, 1);
    /// The name is there, and has no record of the type asked for.
    const EMPTY: Fake = Fake::Says(Duration::ZERO, 0, 0);
    const NXDOMAIN: Fake = Fake::Says(Duration::ZERO, RCODE_NXDOMAIN, 0);
    const REFUSED: Fake = Fake::Says(Duration::ZERO, RCODE_REFUSED, 0);
    const SERVFAIL: Fake = Fake::Says(Duration::ZERO, RCODE_SERVFAIL, 0);

    struct FakeDns {
        addr: SocketAddr,
        asked: Arc<AtomicUsize>,
        does: Arc<Mutex<Fake>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl FakeDns {
        async fn start(does: Fake) -> Self {
            Self::on(Ipv4Addr::LOCALHOST.into(), does)
                .await
                .expect("a DNS server on loopback")
        }

        async fn on(ip: IpAddr, does: Fake) -> io::Result<Self> {
            let socket = Arc::new(UdpSocket::bind((ip, 0)).await?);
            let addr = socket.local_addr()?;
            let asked = Arc::new(AtomicUsize::new(0));
            let does = Arc::new(Mutex::new(does));
            let (count, mode) = (Arc::clone(&asked), Arc::clone(&does));
            let task = tokio::spawn(async move {
                let mut buffer = [0_u8; 512];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    count.fetch_add(1, Ordering::SeqCst);
                    let now = *mode.lock().expect("what the server does");
                    let Fake::Says(after, code, records) = now else {
                        continue;
                    };
                    let answer = answer_of(&buffer[..len], code, records, addr.port());
                    let socket = Arc::clone(&socket);
                    tokio::spawn(async move {
                        sleep(after).await;
                        let _ = socket.send_to(&answer, from).await;
                    });
                }
            });
            Ok(Self {
                addr,
                asked,
                does,
                task,
            })
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }

        fn now(&self, does: Fake) {
            *self.does.lock().expect("what the server does") = does;
        }
    }

    impl Drop for FakeDns {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// An answer to `query` that names its server where no reader looks.
    fn answer_of(query: &[u8], code: u8, records: u8, server: u16) -> Vec<u8> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        answer[3] = 0x80 | code;
        answer[7] = records;
        answer.extend_from_slice(&server.to_be_bytes());
        answer
    }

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

    /// Asks for an address: who answered, and how long it took.
    async fn timed(servers: &Arc<DnsServers>) -> (u16, Duration) {
        let start = Instant::now();
        let answer = ask(servers, TYPE_A).await;
        (by(answer), start.elapsed())
    }

    /// The server an answer came from.
    fn by(answer: io::Result<Vec<u8>>) -> u16 {
        let answer = answer.expect("an answer");
        let port = answer[answer.len() - 2..].try_into().expect("two bytes");
        u16::from_be_bytes(port)
    }

    fn budget(
        permits: &Arc<Semaphore>,
    ) -> impl Fn() -> io::Result<OwnedSemaphorePermit> + Send + Sync + 'static {
        let permits = Arc::clone(permits);
        move || {
            Arc::clone(&permits)
                .try_acquire_owned()
                .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))
        }
    }

    #[tokio::test]
    async fn a_server_that_answers_is_asked_alone() {
        for word in [OK, EMPTY, NXDOMAIN] {
            let (own, other) = (FakeDns::start(word).await, FakeDns::start(OK).await);
            let ring = servers(&[&own, &other]);
            for _ in 0..3 {
                assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
            }
            assert_eq!((own.asked(), other.asked()), (3, 0));
        }
    }

    /// It may refuse only what is not its network's: it is asked again every
    /// time, and the one that helped is the only other then.
    #[tokio::test]
    async fn a_refusing_server_is_answered_for_at_once() {
        let own = FakeDns::start(REFUSED).await;
        let silent = FakeDns::start(Fake::Silent).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &silent, &other]);
        let (who, took) = timed(&ring).await;
        assert_eq!(who, other.addr.port());
        assert!(took < SLOW_ANSWER, "{took:?}");
        assert_eq!(ring.preferred(), own.addr);
        let (who, took) = timed(&ring).await;
        assert_eq!(who, other.addr.port());
        assert!(took < HEAD_START, "{took:?}");
        assert_eq!((own.asked(), silent.asked(), other.asked()), (2, 1, 2));
        own.now(OK);
        assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
    }

    /// A name it cannot look up (a broken signature, say) another may.
    #[tokio::test]
    async fn a_failed_lookup_is_answered_by_another() {
        let own = FakeDns::start(SERVFAIL).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &other]);
        assert_eq!(by(ask(&ring, TYPE_A).await), other.addr.port());
        other.now(NXDOMAIN);
        let (who, took) = timed(&ring).await;
        assert_eq!(who, other.addr.port());
        assert!(took < SLOW_ANSWER, "{took:?}");
    }

    /// The network's server is gone: one lookup waits for it, and the ones
    /// after that do not.
    #[tokio::test]
    async fn a_silent_server_costs_one_slow_lookup() {
        let own = FakeDns::start(Fake::Silent).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &other]);
        let (who, took) = timed(&ring).await;
        assert_eq!(who, other.addr.port());
        assert!(took >= SLOW_ANSWER && took < OWN_NAME, "{took:?}");
        assert_eq!(ring.preferred(), other.addr, "TCP goes to who answers");
        for _ in 0..3 {
            let (who, took) = timed(&ring).await;
            assert_eq!(who, other.addr.port());
            assert!(took < SLOW_ANSWER / 2, "{took:?}");
        }
        // Twice by the first query, which could have been lost.
        assert_eq!((own.asked(), other.asked()), (5, 4));
    }

    #[tokio::test]
    async fn a_server_that_is_back_is_asked_alone_again() {
        // The second time the other one is always the quicker.
        for back in [OK, OK.after(150)] {
            let own = FakeDns::start(Fake::Silent).await;
            let other = FakeDns::start(OK.after(20)).await;
            let ring = servers(&[&own, &other]);
            assert_eq!(by(ask(&ring, TYPE_A).await), other.addr.port());
            own.now(back);
            ask(&ring, TYPE_A).await.expect("an answer");
            sleep(Duration::from_millis(250)).await;
            assert_eq!(ring.preferred(), own.addr);
            let asked = other.asked();
            assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
            assert_eq!(other.asked(), asked);
        }
    }

    /// An office's name on a slow day: everybody else says there is no such
    /// name, or that it has no address.
    #[tokio::test]
    async fn a_name_only_the_first_server_knows_is_waited_for() {
        for word in [NXDOMAIN, EMPTY] {
            let own = FakeDns::start(OK.after(700)).await;
            let other = FakeDns::start(word).await;
            let ring = servers(&[&own, &other]);
            assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
            assert_eq!(other.asked(), 1);
            // And when somebody has answered for it before.
            ring.standing().late = true;
            assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
            assert_eq!(other.asked(), 2);
        }
    }

    #[tokio::test]
    async fn with_the_first_server_gone_another_may_say_there_is_no_such_name() {
        let own = FakeDns::start(Fake::Silent).await;
        let other = FakeDns::start(NXDOMAIN).await;
        let ring = servers(&[&own, &other]);
        let (who, took) = timed(&ring).await;
        assert_eq!(who, other.addr.port());
        assert!(took >= OWN_NAME && took < QUERY_TIMEOUT, "{took:?}");
        // That a name has no IPv6 address is most names' answer.
        other.now(EMPTY);
        let start = Instant::now();
        assert_eq!(by(ask(&ring, TYPE_AAAA).await), other.addr.port());
        assert!(start.elapsed() < SLOW_ANSWER, "{:?}", start.elapsed());
    }

    #[tokio::test]
    async fn a_lost_query_is_asked_again() {
        let own = FakeDns::start(Fake::Silent).await;
        let other = FakeDns::start(Fake::Silent).await;
        let ring = servers(&[&own, &other]);
        let (answer, ()) = tokio::join!(ask(&ring, TYPE_A), async {
            sleep(SLOW_ANSWER / 2).await;
            own.now(OK);
        });
        assert_eq!(by(answer), own.addr.port());
        assert_eq!(own.asked(), 2);
    }

    /// On a link whose answers take long nobody else is asked for that.
    #[tokio::test]
    async fn a_slow_link_is_given_its_time() {
        let own = FakeDns::start(OK.after(300)).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &other]);
        assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
        own.now(OK.after(480));
        assert_eq!(by(ask(&ring, TYPE_A).await), own.addr.port());
        assert_eq!(other.asked(), 0);
    }

    #[tokio::test]
    async fn with_nobody_better_the_first_servers_word_stands() {
        let own = FakeDns::start(REFUSED).await;
        let other = FakeDns::start(SERVFAIL).await;
        let ring = servers(&[&own, &other]);
        let (who, took) = timed(&ring).await;
        assert_eq!(who, own.addr.port());
        assert!(took < SLOW_ANSWER, "{took:?}");
        assert_eq!((own.asked(), other.asked()), (1, 1));
        // A refusal of another type than an address asks nobody else.
        assert_eq!(by(ask(&ring, 65).await), own.addr.port());
        assert_eq!((own.asked(), other.asked()), (2, 1));
        // Others that say nothing are not waited for to the end.
        other.now(Fake::Silent);
        let (who, took) = timed(&ring).await;
        assert_eq!(who, own.addr.port());
        assert!(took < QUERY_TIMEOUT, "{took:?}");
        own.now(Fake::Silent);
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
            .exchange(&query(TYPE_A), &[own.addr], None, || Ok(()))
            .await
            .expect_err("the first server is the runtime's own");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!((own.asked(), forbidden.asked()), (1, 0));
    }

    /// A query's socket takes what anybody sends it: only the servers it has
    /// asked are heard, each for itself.
    #[tokio::test]
    async fn a_stranger_is_not_heard() {
        let own = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("the first server");
        let stranger = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a stranger");
        let not_asked = FakeDns::start(OK).await;
        let addr = own.local_addr().expect("its address");
        let ring = Arc::new(DnsServers::new(addr, [not_asked.addr]).expect("two servers"));
        let (answer, ()) = tokio::join!(ask(&ring, TYPE_A), async {
            let mut buffer = [0_u8; 512];
            let (len, from) = own.recv_from(&mut buffer).await.expect("the query");
            let forged = answer_of(&buffer[..len], 0, 1, 0);
            for _ in 0..MAX_STRAYS / 2 {
                stranger.send_to(&forged, from).await.expect("a forgery");
            }
            let mut other_query = forged.clone();
            other_query[0] ^= 1;
            own.send_to(&other_query, from)
                .await
                .expect("a late answer");
            sleep(Duration::from_millis(50)).await;
            let answer = answer_of(&buffer[..len], 0, 1, addr.port());
            own.send_to(&answer, from).await.expect("the answer");
        });
        assert_eq!(by(answer), addr.port());
        assert_eq!(not_asked.asked(), 0);
    }

    /// As many queries as there are permits, behind a server that says
    /// nothing: each has its socket already, and nobody is left out.
    #[tokio::test]
    async fn a_silent_server_does_not_use_the_budget_up() {
        let own = FakeDns::start(Fake::Silent).await;
        let deaf = FakeDns::start(Fake::Silent).await;
        let other = FakeDns::start(OK).await;
        let ring = servers(&[&own, &deaf, &other]);
        let permits = Arc::new(Semaphore::new(16));
        for _ in 0..2 {
            let mut asking = tokio::task::JoinSet::new();
            for _ in 0..16 {
                let (ring, admit) = (Arc::clone(&ring), budget(&permits));
                asking.spawn(async move { ring.exchange(&query(TYPE_A), &[], None, admit).await });
            }
            while let Some(answer) = asking.join_next().await {
                assert_eq!(by(answer.expect("a query")), other.addr.port());
            }
            // One listens on for the late server, no more.
            assert!(permits.available_permits() >= 15);
            sleep(SLOW_ANSWER).await;
        }
        assert_eq!(permits.available_permits(), 16);
        let _held = Arc::clone(&permits).acquire_many_owned(16).await;
        let error = ring
            .exchange(&query(TYPE_A), &[], None, budget(&permits))
            .await
            .expect_err("no permit");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn a_server_of_the_other_family_needs_a_socket_of_its_own() {
        let own = FakeDns::start(REFUSED).await;
        let Ok(other) = FakeDns::on(Ipv6Addr::LOCALHOST.into(), OK).await else {
            return; // no IPv6 on this machine
        };
        let ring = servers(&[&own, &other]);
        for (permits, who) in [(1, &own), (2, &other)] {
            let permits = Arc::new(Semaphore::new(permits));
            let answer = ring
                .exchange(&query(TYPE_A), &[], None, budget(&permits))
                .await;
            assert_eq!(by(answer), who.addr.port());
        }
        assert_eq!((own.asked(), other.asked()), (2, 1));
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
