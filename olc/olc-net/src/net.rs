// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Every socket the engine opens (`internal/protect`): each goes through the
//! host's protector first ([`set_protector`]: Android's
//! `VpnService.protect`, the iOS extension's interface pin), so the engine's
//! own traffic never loops into the tunnel it carries. A protector that
//! refuses a socket fails the dial with Go's words. A protector installed
//! with [`set_peer_protector`] is told, beside the socket, the address a TCP
//! socket dials ([`protect_to`]), and is asked when the system refused such a
//! dial ([`PeerProtector::refused`]); one installed with [`set_protector`] is
//! handed every socket as before.
//!
//! Names are looked up by the [`crate::resolver`] ring when one is set, else
//! by the system.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// The raw socket handle a protector is handed. On Unix it is a file
/// descriptor. Windows has no `std::os::fd`, and the C ABI gives the app an
/// `i64` (`olc_ffi::SocketProtector`), so the SOCKET value travels in that
/// field without being narrowed.
#[cfg(unix)]
pub type RawFd = std::os::fd::RawFd;

/// The raw socket handle a protector is handed on Windows: the C ABI's
/// `i64` field carries the SOCKET value without narrowing it.
#[cfg(windows)]
pub type RawFd = i64;

/// The handle of a socket, as the protector sees it.
#[cfg(unix)]
fn handle(socket: &impl std::os::fd::AsRawFd) -> RawFd {
    std::os::fd::AsRawFd::as_raw_fd(socket)
}

/// The handle of a socket, as the protector sees it.
#[cfg(windows)]
fn handle(socket: &impl std::os::windows::io::AsRawSocket) -> RawFd {
    std::os::windows::io::AsRawSocket::as_raw_socket(socket) as RawFd
}

/// Decides whether a socket may be used; `false` refuses it
/// (`protect.SetProtector`).
pub type Protector = Arc<dyn Fn(RawFd) -> bool + Send + Sync>;

/// A [`Protector`] that is also told where the socket goes.
pub trait PeerProtector: Send + Sync {
    /// Decides whether `fd` may be used; `false` refuses it. `peer` is the
    /// address a TCP socket dials, `None` where the engine does not know it
    /// (a UDP socket, bound before its peers are known).
    fn allows(&self, fd: RawFd, peer: Option<SocketAddr>) -> bool;

    /// Asked when the system refused to connect a TCP socket this protector
    /// allowed for `peer`. `Ok`: the dial is made once more, with a socket
    /// this protector is not handed. `Err`: the dial ends with this error, by
    /// default `refusal`, the system's own.
    ///
    /// # Errors
    /// The one the dial ends with.
    fn refused(&self, peer: SocketAddr, refusal: io::Error) -> io::Result<()> {
        let _ = peer;
        Err(refusal)
    }
}

/// A [`Protector`] in the place of one that is told the peer.
struct Untold(Protector);

impl PeerProtector for Untold {
    fn allows(&self, fd: RawFd, _peer: Option<SocketAddr>) -> bool {
        (self.0)(fd)
    }
}

static PROTECTOR: RwLock<Option<Arc<dyn PeerProtector>>> = RwLock::new(None);

/// Go's dial timeout for the engine's own connections (`defaultDialTimeout`).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Installs the protector; `None` removes it.
pub fn set_protector(p: Option<Protector>) {
    set_peer_protector(p.map(|p| -> Arc<dyn PeerProtector> { Arc::new(Untold(p)) }));
}

/// Installs a protector that is told the peer; `None` removes it. It takes
/// the place of one installed with [`set_protector`].
pub fn set_peer_protector(p: Option<Arc<dyn PeerProtector>>) {
    *PROTECTOR.write().unwrap_or_else(PoisonError::into_inner) = p;
}

/// A lookup of names, in place of the resolver ring's.
pub type Lookup = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>> + Send + Sync,
>;

/// The protector and the lookup of one task's dials, in place of the
/// process's: a request made for a caller that has its own.
#[derive(Clone, Default)]
pub struct Scope {
    /// Without one, the process's protector is used.
    pub protector: Option<Arc<dyn PeerProtector>>,
    /// Without one, the resolver ring is used.
    pub lookup: Option<Lookup>,
}

tokio::task_local! {
    static SCOPE: Scope;
}

/// Runs `work` with `scope` for every dial its own task makes; a task it
/// spawns has the process's again.
pub async fn scoped<F: Future>(scope: Scope, work: F) -> F::Output {
    SCOPE.scope(scope, work).await
}

/// The scope of this task's dials, for one made on its behalf elsewhere.
pub(crate) fn current_scope() -> Scope {
    SCOPE.try_with(Clone::clone).unwrap_or_default()
}

/// The protector in force, if there is one.
fn installed() -> Option<Arc<dyn PeerProtector>> {
    if let Ok(Some(scoped)) = SCOPE.try_with(|scope| scope.protector.clone()) {
        return Some(scoped);
    }
    PROTECTOR
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Whether a protector is installed (`protect.HasProtector`).
pub fn has_protector() -> bool {
    installed().is_some()
}

/// Runs the protector on a socket, if there is one.
///
/// # Errors
/// `protect: socket protector rejected the socket`.
pub fn protect(fd: RawFd) -> io::Result<()> {
    protect_peer(fd, None)
}

/// [`protect`] for a socket that will connect or send to `peer`.
///
/// # Errors
/// As [`protect`].
pub fn protect_to(fd: RawFd, peer: SocketAddr) -> io::Result<()> {
    protect_peer(fd, Some(peer))
}

fn protect_peer(fd: RawFd, peer: Option<SocketAddr>) -> io::Result<()> {
    match installed() {
        Some(p) if !p.allows(fd, peer) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protect: socket protector rejected the socket",
        )),
        _ => Ok(()),
    }
}

/// Dials `addr` over TCP from a protected socket, within [`DIAL_TIMEOUT`].
///
/// # Errors
/// The protector's refusal, the dial's error, or a timeout.
pub async fn dial_tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    dial_tcp_with(addr, None).await
}

/// A TCP socket for `addr`'s family; `send_buffer`, when given, bounds what
/// the kernel holds unsent (`SO_SNDBUF`), set before the dial so autotuning
/// never grows it.
fn free_tcp_socket(addr: SocketAddr, send_buffer: Option<u32>) -> io::Result<TcpSocket> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(n) = send_buffer {
        socket.set_send_buffer_size(n)?;
    }
    Ok(socket)
}

/// [`free_tcp_socket`], protected.
fn tcp_socket(addr: SocketAddr, send_buffer: Option<u32>) -> io::Result<TcpSocket> {
    let socket = free_tcp_socket(addr, send_buffer)?;
    protect_to(handle(&socket), addr)?;
    Ok(socket)
}

/// Connects `socket` within [`DIAL_TIMEOUT`]. The connection sends what it is
/// given at once, as every one of Go's does (`TCP_NODELAY`): left to itself
/// the system keeps a small packet back until the one before it is
/// acknowledged.
async fn connect(socket: TcpSocket, addr: SocketAddr) -> io::Result<TcpStream> {
    match tokio::time::timeout(DIAL_TIMEOUT, socket.connect(addr)).await {
        Ok(stream) => {
            let stream = stream?;
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("dial tcp {addr}: i/o timeout"),
        )),
    }
}

/// [`dial_tcp`] with the kernel's send buffer bounded to `send_buffer`.
///
/// # Errors
/// As [`dial_tcp`], or the socket option's.
pub async fn dial_tcp_with(addr: SocketAddr, send_buffer: Option<u32>) -> io::Result<TcpStream> {
    let refusal = match connect(tcp_socket(addr, send_buffer)?, addr).await {
        Err(refusal) => refusal,
        stream => return stream,
    };
    match installed() {
        Some(protector) => protector.refused(addr, refusal)?,
        None => return Err(refusal),
    }
    connect(free_tcp_socket(addr, send_buffer)?, addr).await
}

/// Dials `host:port` (a name or a literal) over TCP: every address the
/// lookup gives, in order, until one answers.
///
/// # Errors
/// The last dial's error, or the lookup's. That there is no way to an address
/// does not take the place of another one's error.
pub async fn dial_tcp_host(host_port: &str) -> io::Result<TcpStream> {
    dial_tcp_host_with(host_port, None).await
}

/// [`dial_tcp_host`] with the kernel's send buffer bounded to `send_buffer`.
///
/// # Errors
/// As [`dial_tcp_host`].
pub async fn dial_tcp_host_with(
    host_port: &str,
    send_buffer: Option<u32>,
) -> io::Result<TcpStream> {
    dial_tcp_route(host_port, send_buffer, &Route::default()).await
}

/// The most hosts [`Known`] keeps.
pub const KNOWN_HOSTS: usize = 8;
/// The most stalled addresses it keeps for one host.
pub const KNOWN_ADDRS: usize = 32;
/// The longest `host:port` it keeps.
pub const KNOWN_NAME_LEN: usize = 261;

/// What dials of a few hosts have learnt of their addresses: the one that
/// last delivered, dialled first, and the stalled ones, dialled last. At most
/// [`KNOWN_HOSTS`] hosts, the oldest going first, of one delivering and
/// [`KNOWN_ADDRS`] stalled addresses each. A host is forgotten when nothing
/// of it answers; everything is, by [`Known::clear`], when the knowledge may
/// be another network's.
#[derive(Default)]
pub struct Known {
    hosts: Mutex<Vec<Host>>,
    /// Addresses a caller has for a host, in place of a lookup.
    fixed: Mutex<Vec<(String, Vec<IpAddr>)>>,
}

struct Host {
    name: String,
    good: Option<IpAddr>,
    stalled: Vec<IpAddr>,
}

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Known {
    fn with(&self, name: &str, f: impl FnOnce(&mut Host)) {
        if name.len() > KNOWN_NAME_LEN {
            return;
        }
        let mut hosts = held(&self.hosts);
        let at = hosts
            .iter()
            .position(|h| h.name == name)
            .unwrap_or_else(|| {
                if hosts.len() >= KNOWN_HOSTS {
                    hosts.remove(0);
                }
                hosts.push(Host {
                    name: name.to_owned(),
                    good: None,
                    stalled: Vec::new(),
                });
                hosts.len() - 1
            });
        f(&mut hosts[at]);
    }

    /// `ip` delivered what was asked of `name` (`host:port`).
    pub fn good(&self, name: &str, ip: IpAddr) {
        self.with(name, |h| {
            h.stalled.retain(|a| *a != ip);
            h.good = Some(ip);
        });
    }

    /// A reply or a handshake stalled at `ip`.
    pub fn stalled(&self, name: &str, ip: IpAddr) {
        self.with(name, |h| {
            if h.good == Some(ip) {
                h.good = None;
            }
            h.stalled.retain(|a| *a != ip);
            if h.stalled.len() >= KNOWN_ADDRS {
                h.stalled.remove(0);
            }
            h.stalled.push(ip);
        });
    }

    /// Drops what is held of `name`.
    pub fn forget(&self, name: &str) {
        held(&self.hosts).retain(|h| h.name != name);
    }

    /// Drops what is held of every host.
    pub fn clear(&self) {
        held(&self.hosts).clear();
    }

    /// Whether nothing is held of any host.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        held(&self.hosts).is_empty()
    }

    /// Gives `name` these addresses, in this order, in place of a lookup.
    pub fn fix(&self, name: &str, addrs: &[IpAddr]) {
        held(&self.fixed).push((name.to_owned(), addrs.to_vec()));
    }

    fn fixed(&self, name: &str) -> Option<Vec<IpAddr>> {
        held(&self.fixed)
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, a)| a.clone())
    }

    /// Puts `addrs` of `name` in the order they are dialled: the one that
    /// delivered, those nothing is known of in the order given, the stalled
    /// ones, the longest ago first.
    pub fn order(&self, name: &str, addrs: &mut [IpAddr]) {
        let hosts = held(&self.hosts);
        let Some(h) = hosts.iter().find(|h| h.name == name) else {
            return;
        };
        addrs.sort_by_key(|ip| {
            if h.good == Some(*ip) {
                return 0;
            }
            h.stalled.iter().position(|s| s == ip).map_or(1, |i| i + 2)
        });
    }
}

/// What a dial is told beside its host. The default knows nothing and bounds
/// no handshake: it dials as [`dial_tcp_host`] does.
#[derive(Clone, Copy, Default)]
pub struct Route<'a> {
    /// The host's addresses as earlier dials found them.
    pub known: Option<&'a Known>,
    /// Told the address before each connect.
    pub dialling: Option<&'a Mutex<Option<IpAddr>>>,
    /// The bound of the TLS handshake ([`crate::stream::dial_route`]).
    pub handshake: Option<Duration>,
    /// The longest a request's connection may give no byte, before the answer
    /// or in the middle of it ([`crate::session`]): a request that
    /// runs it out is written again, to the next address. Only for a request
    /// that is harmless when the server has it twice.
    pub answer: Option<Duration>,
}

/// [`dial_tcp_host_with`] along `route`.
///
/// # Errors
/// As [`dial_tcp_host`].
pub async fn dial_tcp_route(
    host_port: &str,
    send_buffer: Option<u32>,
    route: &Route<'_>,
) -> io::Result<TcpStream> {
    let (host, port) = split_host_port(host_port)?;
    let mut addrs = match route.known.and_then(|k| k.fixed(host_port)) {
        Some(addrs) => addrs,
        None => lookup(host).await?,
    };
    if let Some(known) = route.known {
        known.order(host_port, &mut addrs);
    }
    let mut why = None;
    for ip in addrs {
        if let Some(dialling) = route.dialling {
            *dialling.lock().unwrap_or_else(PoisonError::into_inner) = Some(ip);
        }
        match dial_tcp_with(SocketAddr::new(ip, port), send_buffer).await {
            Ok(s) => return Ok(s),
            Err(e) => why = Some(telling(why, e)),
        }
    }
    if let Some(known) = route.known {
        known.forget(host_port);
    }
    Err(why.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("no address for {host}"))
    }))
}

/// The scope's lookup, else the resolver ring's. A literal is itself.
async fn lookup(host: &str) -> io::Result<Vec<IpAddr>> {
    let scoped = SCOPE.try_with(|scope| scope.lookup.clone()).ok().flatten();
    match scoped {
        Some(scoped) if host.parse::<IpAddr>().is_err() => scoped(host.to_owned()).await,
        _ => crate::resolver::lookup(host).await,
    }
}

/// Which error to tell of a host whose addresses all failed: the last one. But
/// that there is no way to an address (an IPv6 one where there is no IPv6)
/// does not hide what was wrong with another.
fn telling(before: Option<io::Error>, last: io::Error) -> io::Error {
    let no_way = |e: &io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::NetworkUnreachable | io::ErrorKind::AddrNotAvailable
        )
    };
    match before {
        Some(before) if no_way(&last) && !no_way(&before) => before,
        _ => last,
    }
}

/// A UDP socket bound to the unspecified address of `family`'s kind,
/// protected.
///
/// # Errors
/// The bind's error or the protector's refusal.
pub async fn udp_socket(family: IpAddr) -> io::Result<UdpSocket> {
    let bind: SocketAddr = if family.is_ipv4() {
        "0.0.0.0:0".parse().expect("literal")
    } else {
        "[::]:0".parse().expect("literal")
    };
    let socket = UdpSocket::bind(bind).await?;
    protect(handle(&socket))?;
    Ok(socket)
}

/// Whether the host protector accepts a socket right now
/// (`protect.ProbeRoute`).
///
/// It is a statement about the device, not about any host. The iOS pin
/// refuses every socket while no physical interface carries traffic out,
/// and that refusal is all the engine sees of a phone that has just lost
/// its network: every dial fails at once. Asking with one socket that is
/// never used lets a reconnect wait for the route instead of dialing to
/// learn the same thing. Without a protector there is nothing to ask.
///
/// One UDP socket is opened, shown to the protector and closed: IPv4, then
/// IPv6 when that one could not be opened or was refused. Nothing is sent.
#[must_use]
pub fn probe_route() -> bool {
    if !has_protector() {
        return true;
    }
    ["0.0.0.0:0", "[::]:0"].into_iter().any(|bind| {
        std::net::UdpSocket::bind(bind).is_ok_and(|socket| protect(handle(&socket)).is_ok())
    })
}

/// Splits `host:port`, `[v6]:port` included.
///
/// # Errors
/// `InvalidInput` for an address without a port.
pub fn split_host_port(s: &str) -> io::Result<(&str, u16)> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("address {s}: missing port"),
        )
    };
    let (host, port) = s.rsplit_once(':').ok_or_else(bad)?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port = port.parse().map_err(|_| bad())?;
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    /// The one that delivered goes first, the stalled last; hosts and
    /// addresses are bounded.
    #[test]
    fn what_is_known_of_a_host_orders_its_addresses() {
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let known = Known::default();
        known.stalled("a:1", ip(1));
        known.stalled("a:1", ip(2));
        known.good("a:1", ip(4));
        let mut addrs = [ip(1), ip(2), ip(3), ip(4)];
        known.order("a:1", &mut addrs);
        assert_eq!(addrs, [ip(4), ip(3), ip(1), ip(2)]);
        known.stalled("a:1", ip(4));
        known.order("a:1", &mut addrs);
        assert_eq!(addrs, [ip(3), ip(1), ip(2), ip(4)]);
        for n in 0..100 {
            known.stalled("a:1", ip(n));
        }
        assert_eq!(held(&known.hosts)[0].stalled.len(), KNOWN_ADDRS);
        for n in 0..20 {
            known.good(&format!("h{n}:1"), ip(1));
        }
        assert_eq!(held(&known.hosts).len(), KNOWN_HOSTS);
        known.forget("h19:1");
        assert_eq!(held(&known.hosts).len(), KNOWN_HOSTS - 1);
        known.clear();
        assert!(known.is_empty());
    }

    /// Whatever dials: the signalling's sockets, a media relay's and a direct
    /// connection's all come from here.
    #[tokio::test]
    async fn a_dialled_connection_keeps_no_small_packet_back() {
        let there = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = there.local_addr().unwrap();
        for buffer in [None, Some(64 * 1024)] {
            let conn = dial_tcp_with(addr, buffer).await.unwrap();
            assert!(conn.nodelay().unwrap(), "send buffer {buffer:?}");
        }
    }

    use std::sync::Mutex;

    use super::*;

    // The handle a protector sees is the socket's own, on both OSes.
    #[cfg(unix)]
    fn test_handle(socket: &impl std::os::fd::AsRawFd) -> RawFd {
        std::os::fd::AsRawFd::as_raw_fd(socket)
    }
    #[cfg(windows)]
    fn test_handle(socket: &impl std::os::windows::io::AsRawSocket) -> RawFd {
        std::os::windows::io::AsRawSocket::as_raw_socket(socket) as RawFd
    }

    #[test]
    fn a_protector_is_handed_the_sockets_raw_handle() {
        // The protector is the process's: other tests' dials pass through it
        // while it is installed, so every handle is kept.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        set_protector(Some(Arc::new(move |handle| {
            record.lock().unwrap().push(handle);
            true
        })));
        let socket = tcp_socket("127.0.0.1:9".parse().unwrap(), None).unwrap();
        set_protector(None);
        assert!(seen.lock().unwrap().contains(&test_handle(&socket)));
    }

    #[test]
    fn a_send_buffer_bound_is_set_on_the_socket_before_it_dials() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let bounded = tcp_socket(addr, Some(512 * 1024)).unwrap();
        // Unix keeps twice what was asked (the kernel's bookkeeping share);
        // Windows reports the value set. Both are at least the bound.
        let got = bounded.send_buffer_size().unwrap();
        assert!(got >= 512 * 1024, "{got}");
        let small = tcp_socket(addr, Some(64 * 1024)).unwrap();
        assert!(small.send_buffer_size().unwrap() < got);
    }

    #[test]
    fn no_way_to_one_address_does_not_hide_what_was_wrong_with_another() {
        use io::ErrorKind::{
            AddrNotAvailable, ConnectionRefused, NetworkUnreachable, Other, TimedOut,
        };
        for (first, second, told) in [
            (TimedOut, NetworkUnreachable, TimedOut),
            (Other, AddrNotAvailable, Other),
            (NetworkUnreachable, ConnectionRefused, ConnectionRefused),
            (TimedOut, ConnectionRefused, ConnectionRefused),
            (AddrNotAvailable, NetworkUnreachable, NetworkUnreachable),
        ] {
            let why = telling(Some(telling(None, first.into())), second.into());
            assert_eq!(why.kind(), told, "{first:?}, then {second:?}");
        }
    }

    #[test]
    fn host_port_splits_as_go() {
        assert_eq!(split_host_port("1.2.3.4:53").unwrap(), ("1.2.3.4", 53));
        assert_eq!(split_host_port("[::1]:443").unwrap(), ("::1", 443));
        assert_eq!(split_host_port("a.example:80").unwrap(), ("a.example", 80));
        assert!(split_host_port("a.example").is_err());
    }
}
