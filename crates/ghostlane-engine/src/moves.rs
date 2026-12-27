//! The computer moves to another network while a line runs: another Wi-Fi, a
//! cable, a wake from sleep. A phone's system says so and the app tells the
//! core; the engine is a child with no command channel, so it looks itself.
//!
//! Not told, a line goes on using what it kept of the old network. The
//! address its connections left from is no longer the computer's, nothing
//! answers them and nothing ends them, and every new flow is put on the
//! connection the line shares between flows (XHTTP over HTTP/2, gRPC) until a
//! keepalive gives it up, a minute later or never.
//!
//! So once a second the system is asked which address a socket of the line
//! would leave from ([`leaving_from`]):
//!
//! - The way out is another one, or the network went away and came back
//!   ([`Place`]): what is kept between flows is let go, so that none of it
//!   serves a new one (`Core::network_changed`).
//! - An address is no longer the computer's: the flows that left from it are
//!   dead ([`Behind`]). They are closed, so that the programs behind them dial
//!   again at once. The others are left alone: a Wi-Fi that goes off beside a
//!   cable ends nothing that runs over the cable.
//! - The computer slept: whatever ran is dead (`Core::reset_network`).
//!
//! A line only. A room finds a dead path by itself and joins anew.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::ops::Range;
use std::time::Duration;

use xray_core_rs::{ConnectionId, Core};

use crate::escape::{Escape, RawSocket};
use crate::events::Level;
use crate::Ctx;

/// How often the system is asked.
const EVERY: Duration = Duration::from_secs(1);
/// A look that comes this much later than it was due follows a sleep.
const SLEPT: Duration = Duration::from_secs(30);
/// How many looks a network that had IPv4 may show IPv6 alone and count as
/// not back yet: its IPv6 address can be there seconds before DHCP gives the
/// other one again.
const IPV6_ALONE: u32 = 10;

/// Watches the network under the running `core` and tells it of every move,
/// one log line each. It ends only by being dropped.
pub async fn follow(core: &Core, ctx: &Ctx) -> Infallible {
    let escape = ctx.escape.as_ref();
    let mut place = Place::default();
    let mut behind = Behind::default();
    place.look(leaving_from(escape), false);
    loop {
        let due = uptime() + EVERY;
        tokio::time::sleep(EVERY).await;
        let slept = uptime().saturating_sub(due) > SLEPT;
        let found = place.look(leaving_from(escape), slept);
        if place.away {
            // Nothing that is closed now could dial again.
            continue;
        }
        if found == Found::Slept {
            behind.stays.clear();
            let closed = core.reset_network().closed_connections;
            let line = format!("the computer slept: closed the connections it had ({closed})");
            ctx.events.log(Level::Info, line);
            continue;
        }
        if let Found::Another(before) = found {
            core.network_changed();
            // Once the core is told: a flow that came in between may be on
            // what was kept, and is counted with the old ones.
            if let Some(before) = before {
                behind.leave(before, &flows(core));
            }
        }
        let closed = close(core, &behind.lost(held));
        if closed > 0 {
            let line =
                format!("the network changed: closed the connections of the old one ({closed})");
            ctx.events.log(Level::Info, line);
        } else if found != Found::Same {
            let line = "the network changed: new connections leave by it".to_owned();
            ctx.events.log(Level::Info, line);
        }
    }
}

/// The flows of `core`, in the order they came.
fn flows(core: &Core) -> Vec<ConnectionId> {
    let running = core.connection_snapshot().connections;
    running.into_iter().map(|flow| flow.id).collect()
}

/// Closes the flows of `core` whose numbers are in one of `lost`, and says
/// how many there were.
fn close(core: &Core, lost: &[Range<u64>]) -> usize {
    if lost.is_empty() {
        return 0;
    }
    let is_lost = |flow: &ConnectionId| lost.iter().any(|flows| flows.contains(&flow.get()));
    flows(core)
        .into_iter()
        .filter(is_lost)
        .filter(|flow| core.close_connection(*flow).is_ok())
        .count()
}

/// The time since the computer started, its sleeps among it. Nobody sets this
/// clock. The timers of Linux and macOS stand still in a sleep.
#[cfg(unix)]
fn uptime() -> Duration {
    #[cfg(target_os = "linux")]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    #[cfg(not(target_os = "linux"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC_RAW;
    // SAFETY: an all-zero timespec is a valid value.
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `now` is valid for a write of a timespec.
    unsafe { libc::clock_gettime(CLOCK, &mut now) };
    // The two are of different types where a `long` has 32 bits.
    Duration::from_secs(u64::try_from(now.tv_sec).unwrap_or(0))
        + Duration::from_nanos(u64::try_from(now.tv_nsec).unwrap_or(0))
}

/// The time since the computer started, its sleeps among it.
#[cfg(windows)]
fn uptime() -> Duration {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount64() -> u64;
    }
    // SAFETY: the call takes nothing and only reads a counter.
    Duration::from_millis(unsafe { GetTickCount64() })
}

/// What a look at the network found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// The line leaves as it did, or there is no network to leave by.
    Same,
    /// It leaves by another way than it did, from the address named here, or
    /// the network was away.
    Another(Option<IpAddr>),
    /// The computer slept.
    Slept,
}

/// Where the line leaves from, as the looks so far found it.
#[derive(Default)]
struct Place {
    /// The last address found. While there is no network it stays: what comes
    /// after is held to it.
    address: Option<IpAddr>,
    /// There was no network at the last look.
    away: bool,
    /// The looks since the last IPv4 address that found IPv6 alone.
    ipv6_alone: u32,
    /// The computer slept since there was a network last.
    slept: bool,
}

impl Place {
    /// One look: `now` is the address a socket of the line would leave from,
    /// and `slept` whether the computer slept since the look before.
    fn look(&mut self, now: Option<IpAddr>, slept: bool) -> Found {
        self.slept |= slept;
        let Some(now) = now.filter(|now| !self.waits_for_ipv4(*now)) else {
            self.away = true;
            return Found::Same;
        };
        let away = std::mem::take(&mut self.away);
        let slept = std::mem::take(&mut self.slept);
        let before = self.address.replace(now).filter(|before| *before != now);
        if slept {
            Found::Slept
        } else if before.is_some() || away {
            Found::Another(before)
        } else {
            Found::Same
        }
    }

    /// Whether `now` is only half of a network that is coming back. After a
    /// sleep nothing runs that an early answer could end.
    fn waits_for_ipv4(&mut self, now: IpAddr) -> bool {
        let half = now.is_ipv6() && self.address.is_some_and(|before| before.is_ipv4());
        self.ipv6_alone = if half { self.ipv6_alone + 1 } else { 0 };
        half && !self.slept && self.ipv6_alone <= IPV6_ALONE
    }
}

/// The flows that left from an address before the present one. They may live
/// on for as long as the computer has it.
#[derive(Default)]
struct Behind {
    /// Each such address with the numbers of the flows opened while the line
    /// left from it. The core counts its flows up.
    stays: Vec<(IpAddr, Range<u64>)>,
    /// The number the flows of the present address begin with.
    first: u64,
}

impl Behind {
    /// The line leaves from `address` no more. `running` are its flows, in the
    /// order they came.
    fn leave(&mut self, address: IpAddr, running: &[ConnectionId]) {
        let next = running.last().map_or(0, |last| last.get() + 1);
        let flows = self.first..next.max(self.first);
        self.first = flows.end;
        self.stays.push((address, flows));
        self.stays
            .retain(|(_, flows)| running.iter().any(|flow| flows.contains(&flow.get())));
    }

    /// The flows whose address is no longer `held`. They are said once.
    fn lost(&mut self, held: impl Fn(IpAddr) -> bool) -> Vec<Range<u64>> {
        let mut lost = Vec::new();
        self.stays.retain(|(address, flows)| {
            let held = held(*address);
            if !held {
                lost.push(flows.clone());
            }
            held
        });
        lost
    }
}

/// The address a socket of the line would leave from now; `None` while there
/// is no network.
///
/// The IPv4 one speaks for both families, and the IPv6 one only where there
/// is no IPv4: a computer that stays where it is takes a new temporary IPv6
/// address every day (RFC 8981).
pub(crate) fn leaving_from(escape: Option<&Escape>) -> Option<IpAddr> {
    // Addresses kept for documentation: far away, and nobody's.
    let far = [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ];
    far.into_iter()
        .find_map(|peer| address_towards(peer, escape).ok())
}

/// The address a datagram to `peer` would leave from, by the way out when the
/// session names one. A datagram socket that is given its peer is routed and
/// sends nothing.
///
/// It is asked at a port nobody uses: some programs refuse a datagram socket
/// one that is used, 443 to keep browsers from QUIC.
pub(crate) fn address_towards(peer: IpAddr, escape: Option<&Escape>) -> io::Result<IpAddr> {
    let any = match peer {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let peer = SocketAddr::new(peer, 9);
    let socket = UdpSocket::bind((any, 0))?;
    if let Some(escape) = escape {
        escape.bind(raw(&socket)?, Some(peer))?;
        #[cfg(target_os = "linux")]
        if peer.is_ipv4() {
            holds_ipv4(&socket, escape.interface())?;
        }
    }
    socket.connect(peer)?;
    Ok(socket.local_addr()?.ip())
}

#[cfg(unix)]
fn raw(socket: &UdpSocket) -> io::Result<RawSocket> {
    use std::os::fd::AsRawFd;
    Ok(RawSocket::from(socket.as_raw_fd()))
}

#[cfg(windows)]
fn raw(socket: &UdpSocket) -> io::Result<RawSocket> {
    use std::os::windows::io::AsRawSocket;
    RawSocket::try_from(socket.as_raw_socket()).map_err(io::Error::other)
}

/// Refuses when `interface` holds no IPv4 address. Linux does not: it takes
/// the peer of a socket bound to such an interface for a neighbour and lends
/// the socket an address of another one, the tunnel's for example.
#[cfg(target_os = "linux")]
fn holds_ipv4(socket: &UdpSocket, interface: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: an all-zero ifreq is a valid value.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // The last byte stays zero and ends the name.
    let room = request.ifr_name.len() - 1;
    for (to, from) in request.ifr_name[..room]
        .iter_mut()
        .zip(interface.as_bytes())
    {
        *to = libc::c_char::from_ne_bytes([*from]);
    }
    // SAFETY: SIOCGIFADDR reads the name in `request` and writes an address
    // beside it.
    let status = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFADDR as _,
            std::ptr::from_mut(&mut request),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether `address` is the computer's: a socket can be bound to it. Any
/// refusal but the one that says it is not leaves the flows alone.
fn held(address: IpAddr) -> bool {
    !matches!(
        UdpSocket::bind((address, 0)),
        Err(refusal) if refusal.kind() == io::ErrorKind::AddrNotAvailable
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::escape::Binder;

    const HOME: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    const HOME6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x20));
    const OFFICE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 7));

    fn at(address: IpAddr) -> Place {
        let mut place = Place::default();
        assert_eq!(place.look(Some(address), false), Found::Same);
        place
    }

    fn numbered(flows: impl IntoIterator<Item = u64>) -> Vec<ConnectionId> {
        flows
            .into_iter()
            .filter_map(ConnectionId::from_raw)
            .collect()
    }

    #[test]
    fn a_network_that_stays_is_left_alone() {
        let mut place = at(HOME);
        for _ in 0..3 {
            assert_eq!(place.look(Some(HOME), false), Found::Same);
        }
    }

    #[test]
    fn a_move_names_the_address_left_and_is_said_once() {
        let mut place = at(HOME);
        assert_eq!(place.look(Some(OFFICE), false), Found::Another(Some(HOME)));
        assert_eq!(place.look(Some(OFFICE), false), Found::Same);

        // The same with no network between the two.
        assert_eq!(place.look(None, false), Found::Same);
        assert_eq!(place.look(Some(HOME), false), Found::Another(Some(OFFICE)));
        assert_eq!(place.look(Some(HOME), false), Found::Same);
    }

    /// The IPv6 half of a network can be back before its IPv4 one.
    #[test]
    fn ipv6_that_is_back_first_is_no_move() {
        let mut place = at(HOME);
        assert_eq!(place.look(None, false), Found::Same);
        for _ in 0..IPV6_ALONE {
            assert_eq!(place.look(Some(HOME6), false), Found::Same);
        }
        assert_eq!(place.look(Some(HOME), false), Found::Another(None));
        assert_eq!(place.look(Some(HOME), false), Found::Same);
    }

    /// A network with IPv6 alone is another one all the same, and so is a new
    /// address of the computer's own there.
    #[test]
    fn a_network_with_ipv6_alone_is_followed_too() {
        let mut place = at(HOME);
        for _ in 0..IPV6_ALONE {
            assert_eq!(place.look(Some(HOME6), false), Found::Same);
        }
        assert_eq!(place.look(Some(HOME6), false), Found::Another(Some(HOME)));
        let next = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x21));
        assert_eq!(place.look(Some(next), false), Found::Another(Some(HOME6)));
        assert_eq!(place.look(Some(next), false), Found::Same);
    }

    /// A Wi-Fi that drops for a moment: its flows live on, as they do without
    /// a line between.
    #[test]
    fn a_network_that_comes_back_as_it_was_leaves_the_flows() {
        let mut place = at(HOME);
        assert_eq!(place.look(None, false), Found::Same);
        assert_eq!(place.look(None, false), Found::Same);
        assert_eq!(place.look(Some(HOME), false), Found::Another(None));
        assert_eq!(place.look(Some(HOME), false), Found::Same);
    }

    /// The flows are closed when there is a network to dial again by, not
    /// while the computer is still joining one.
    #[test]
    fn a_sleep_ends_the_flows_once_there_is_a_network() {
        let mut place = at(HOME);
        assert_eq!(place.look(Some(HOME), true), Found::Slept);
        assert_eq!(place.look(Some(HOME), false), Found::Same);

        assert_eq!(place.look(None, true), Found::Same);
        assert_eq!(place.look(None, false), Found::Same);
        assert_eq!(place.look(Some(OFFICE), false), Found::Slept);
        assert_eq!(place.look(Some(OFFICE), false), Found::Same);
    }

    /// Nothing that runs outlived the sleep, so nothing is spared by a wait
    /// for the other half of the network.
    #[test]
    fn after_a_sleep_ipv6_alone_is_network_enough() {
        let mut place = at(HOME);
        assert_eq!(place.look(None, true), Found::Same);
        assert_eq!(place.look(Some(HOME6), false), Found::Slept);
        assert_eq!(place.look(Some(HOME), false), Found::Another(Some(HOME6)));
    }

    /// A line started with no network has kept failures at most: they are
    /// let go when one comes.
    #[test]
    fn the_first_network_of_a_line_is_told_too() {
        let mut place = Place::default();
        assert_eq!(place.look(None, false), Found::Same);
        assert_eq!(place.look(Some(HOME), false), Found::Another(None));
    }

    /// The numbers of the flows that are lost, each range by its two ends.
    fn lost(behind: &mut Behind, held: impl Fn(IpAddr) -> bool) -> Vec<(u64, u64)> {
        let lost = behind.lost(held);
        lost.into_iter()
            .map(|flows| (flows.start, flows.end))
            .collect()
    }

    /// Another Wi-Fi: the flows of the old one are said once, all of them.
    #[test]
    fn the_flows_of_an_address_that_is_gone_are_lost_once() {
        let mut behind = Behind::default();
        behind.leave(HOME, &numbered([3, 7, 9]));
        assert_eq!(lost(&mut behind, |_| false), [(0, 10)]);
        assert_eq!(lost(&mut behind, |_| panic!("nobody is left")), []);
    }

    /// A cable beside the Wi-Fi, and the Wi-Fi goes off later: what runs over
    /// the cable is left alone. So is what runs over the Wi-Fi when it is the
    /// cable that is pulled.
    #[test]
    fn the_flows_of_another_address_are_left_alone() {
        let wifi_goes = || {
            let mut behind = Behind::default();
            behind.leave(HOME, &numbered([3, 7]));
            assert_eq!(lost(&mut behind, |_| true), []);
            behind
        };
        assert_eq!(lost(&mut wifi_goes(), |old| old != HOME), [(0, 8)]);

        let mut cable_goes = wifi_goes();
        cable_goes.leave(OFFICE, &numbered([7, 8, 12]));
        assert_eq!(lost(&mut cable_goes, |old| old != OFFICE), [(8, 13)]);
        // The Wi-Fi is the way out again, and goes in its turn.
        cable_goes.leave(HOME, &numbered([7, 20]));
        assert_eq!(lost(&mut cable_goes, |old| old != HOME), [(0, 8), (13, 21)]);
    }

    /// An address none of whose flows is left is not asked for.
    #[test]
    fn an_address_without_flows_is_forgotten() {
        let mut behind = Behind::default();
        behind.leave(HOME, &[]);
        assert_eq!(lost(&mut behind, |_| panic!("it had no flows")), []);

        behind.leave(HOME, &numbered([4]));
        behind.leave(OFFICE, &numbered([6]));
        assert_eq!(lost(&mut behind, |old| old == OFFICE), []);
        assert_eq!(lost(&mut behind, |_| false), [(5, 7)]);
    }

    #[test]
    fn the_clock_of_the_looks_runs() {
        let before = uptime();
        std::thread::sleep(Duration::from_millis(60));
        let passed = uptime().saturating_sub(before);
        assert!(passed >= Duration::from_millis(40), "{passed:?}");
        assert!(passed < SLEPT, "{passed:?}");
    }

    /// A machine with no network has no answer; any other gives an address of
    /// its own that is not loopback's.
    #[test]
    fn the_address_a_socket_would_leave_from_is_the_computers() {
        if let Some(address) = leaving_from(None) {
            assert!(!address.is_loopback(), "{address}");
            assert!(!address.is_unspecified(), "{address}");
            assert!(held(address), "{address}");
        }
        assert!(!held(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))));
    }

    /// The question goes by the session's way out: when that is not there,
    /// neither is a network.
    #[test]
    fn a_way_out_that_refuses_the_socket_is_no_network() {
        struct Refuses;
        impl Binder for Refuses {
            fn bind(&self, _: RawSocket) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::NotFound))
            }
        }
        let escape = Escape::with_binder("eth9", Arc::new(Refuses));
        assert_eq!(leaving_from(Some(&escape)), None);
    }
}
