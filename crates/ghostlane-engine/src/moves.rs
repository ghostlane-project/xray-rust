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
//! would leave from ([`leaving_from`]), and [`Place`] makes of the answers
//! one of two things the core is told:
//!
//! - An address flows left from is gone, or the computer slept: what runs is
//!   dead. The flows are closed, so that the programs behind them dial again
//!   at once, and nothing the core kept serves a new one
//!   (`Core::reset_network`).
//! - The way out is another one while the old address is still here, or the
//!   network went away and came back as it was: what runs may live on and is
//!   left alone; only what is kept between flows is let go
//!   (`Core::network_changed`).
//!
//! A line only. A room finds a dead path by itself and joins anew.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use xray_core_rs::Core;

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
    place.look(leaving_from(escape), false, held);
    loop {
        let due = uptime() + EVERY;
        tokio::time::sleep(EVERY).await;
        let slept = uptime().saturating_sub(due) > SLEPT;
        let line = match place.look(leaving_from(escape), slept, held) {
            Found::Same => continue,
            Found::Another => {
                core.network_changed();
                "the network changed: new connections leave by it".to_owned()
            }
            Found::Gone => format!(
                "the network changed: closed the connections of the old one ({})",
                core.reset_network().closed_connections
            ),
            Found::Slept => format!(
                "the computer slept: closed the connections it had ({})",
                core.reset_network().closed_connections
            ),
        };
        ctx.events.log(Level::Info, line);
    }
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
    let part = |value| u64::try_from(value).unwrap_or(0);
    Duration::from_secs(part(now.tv_sec)) + Duration::from_nanos(part(now.tv_nsec))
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
    /// It leaves by another way while the old one is still here, or the
    /// network was away: what runs may live on, what is kept is not to serve
    /// a new flow.
    Another,
    /// An address the line left from is the computer's no more.
    Gone,
    /// The computer slept.
    Slept,
}

/// Where the line leaves from, as the looks so far found it.
#[derive(Default)]
struct Place {
    /// The last address found. While there is no network it stays: what comes
    /// after is held to it.
    address: Option<IpAddr>,
    /// The IPv4 addresses before it that were still here when the way out
    /// moved on: flows may live on them. An IPv6 one goes by itself within
    /// days of a computer that stays where it is, so none is kept.
    older: Vec<IpAddr>,
    /// There was no network at the last look.
    away: bool,
    /// The looks since the last IPv4 address that found IPv6 alone.
    ipv6_alone: u32,
    /// The computer slept since there was a network last.
    slept: bool,
}

impl Place {
    /// One look: `now` is the address a socket of the line would leave from,
    /// `slept` whether the computer slept since the look before, and `held`
    /// whether an address is the computer's.
    fn look(&mut self, now: Option<IpAddr>, slept: bool, held: impl Fn(IpAddr) -> bool) -> Found {
        self.slept |= slept;
        let Some(now) = now.filter(|now| !self.waits_for_ipv4(*now)) else {
            self.away = true;
            return Found::Same;
        };
        let away = std::mem::take(&mut self.away);
        let slept = std::mem::take(&mut self.slept);
        let before = self.address.replace(now).filter(|before| *before != now);
        self.older.extend(before);
        self.older.retain(|old| *old != now);
        let found = if slept {
            Found::Slept
        } else if !self.older.iter().all(|old| held(*old)) {
            Found::Gone
        } else if before.is_some() || away {
            Found::Another
        } else {
            Found::Same
        };
        match found {
            Found::Gone | Found::Slept => self.older.clear(),
            Found::Another | Found::Same => self.older.retain(IpAddr::is_ipv4),
        }
        found
    }

    /// Whether `now` is only half of a network that is coming back.
    fn waits_for_ipv4(&mut self, now: IpAddr) -> bool {
        let half = now.is_ipv6() && self.address.is_some_and(|before| before.is_ipv4());
        self.ipv6_alone = if half { self.ipv6_alone + 1 } else { 0 };
        half && self.ipv6_alone <= IPV6_ALONE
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
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 9)),
        SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9)),
    ];
    far.into_iter()
        .find_map(|peer| address_towards(peer, escape).ok())
}

/// The address a datagram to `peer` would leave from, by the way out when the
/// session names one. A datagram socket that is given its peer is routed and
/// sends nothing.
pub(crate) fn address_towards(peer: SocketAddr, escape: Option<&Escape>) -> io::Result<IpAddr> {
    let any = match peer {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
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
        assert_eq!(place.look(Some(address), false, unasked), Found::Same);
        place
    }

    fn unasked(address: IpAddr) -> bool {
        panic!("nobody needs to know whether {address} is held");
    }

    fn here(_: IpAddr) -> bool {
        true
    }

    fn not_here(_: IpAddr) -> bool {
        false
    }

    #[test]
    fn a_network_that_stays_is_left_alone() {
        let mut place = at(HOME);
        for _ in 0..3 {
            assert_eq!(place.look(Some(HOME), false, unasked), Found::Same);
        }
    }

    #[test]
    fn an_address_that_is_gone_ends_its_flows_once() {
        let mut place = at(HOME);
        assert_eq!(place.look(Some(OFFICE), false, not_here), Found::Gone);
        assert_eq!(place.look(Some(OFFICE), false, unasked), Found::Same);

        // The same with no network between the two.
        assert_eq!(place.look(None, false, unasked), Found::Same);
        assert_eq!(place.look(Some(HOME), false, not_here), Found::Gone);
        assert_eq!(place.look(Some(HOME), false, unasked), Found::Same);
    }

    /// The question is of the address the flows left from, not of the new one.
    #[test]
    fn it_is_the_old_address_that_is_asked_for() {
        let mut place = at(HOME);
        let asked = std::cell::Cell::new(None);
        place.look(Some(OFFICE), false, |address| {
            asked.set(Some(address));
            true
        });
        assert_eq!(asked.get(), Some(HOME));
    }

    /// A cable beside the Wi-Fi: flows over the Wi-Fi may live on.
    #[test]
    fn another_way_out_beside_the_old_one_leaves_the_flows() {
        let mut place = at(HOME);
        assert_eq!(place.look(Some(OFFICE), false, here), Found::Another);
        assert_eq!(place.look(Some(OFFICE), false, here), Found::Same);
    }

    /// The Wi-Fi goes off later, and the way out stays the cable.
    #[test]
    fn flows_that_stayed_on_the_address_before_end_with_it() {
        let mut place = at(HOME);
        assert_eq!(place.look(Some(OFFICE), false, here), Found::Another);
        assert_eq!(place.look(Some(OFFICE), false, not_here), Found::Gone);
        assert_eq!(place.look(Some(OFFICE), false, unasked), Found::Same);

        // Or the line goes back to it: then it is the other one that counts.
        assert_eq!(place.look(Some(HOME), false, here), Found::Another);
        assert_eq!(
            place.look(Some(OFFICE), false, |old| old == HOME),
            Found::Another
        );
        assert_eq!(place.look(None, false, unasked), Found::Same);
        assert_eq!(
            place.look(Some(OFFICE), false, |old| old != HOME),
            Found::Gone
        );
    }

    /// The IPv6 half of a network can be back before its IPv4 one.
    #[test]
    fn ipv6_that_is_back_first_ends_nothing() {
        let mut place = at(HOME);
        assert_eq!(place.look(None, false, unasked), Found::Same);
        for _ in 0..IPV6_ALONE {
            assert_eq!(place.look(Some(HOME6), false, unasked), Found::Same);
        }
        assert_eq!(place.look(Some(HOME), false, unasked), Found::Another);
        assert_eq!(place.look(Some(HOME), false, unasked), Found::Same);
    }

    /// A network with IPv6 alone is another one all the same. There a new
    /// address of the computer's own ends nothing, nor does the end of the
    /// one before it.
    #[test]
    fn a_network_with_ipv6_alone_is_followed_too() {
        let mut place = at(HOME);
        for _ in 0..IPV6_ALONE {
            assert_eq!(place.look(Some(HOME6), false, unasked), Found::Same);
        }
        assert_eq!(place.look(Some(HOME6), false, not_here), Found::Gone);
        let next = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x21));
        assert_eq!(place.look(Some(next), false, here), Found::Another);
        assert_eq!(place.look(Some(next), false, unasked), Found::Same);
    }

    /// A Wi-Fi that drops for a moment: its flows live on, as they do without
    /// a line between.
    #[test]
    fn a_network_that_comes_back_as_it_was_leaves_the_flows() {
        let mut place = at(HOME);
        assert_eq!(place.look(None, false, unasked), Found::Same);
        assert_eq!(place.look(None, false, unasked), Found::Same);
        assert_eq!(place.look(Some(HOME), false, unasked), Found::Another);
        assert_eq!(place.look(Some(HOME), false, unasked), Found::Same);
    }

    /// The flows are closed when there is a network to dial again by, not
    /// while the computer is still joining one.
    #[test]
    fn a_sleep_ends_the_flows_once_there_is_a_network() {
        let mut place = at(HOME);
        assert_eq!(place.look(Some(HOME), true, unasked), Found::Slept);
        assert_eq!(place.look(Some(HOME), false, unasked), Found::Same);

        assert_eq!(place.look(None, true, unasked), Found::Same);
        assert_eq!(place.look(None, false, unasked), Found::Same);
        assert_eq!(place.look(Some(OFFICE), false, unasked), Found::Slept);
        assert_eq!(place.look(Some(OFFICE), false, unasked), Found::Same);
    }

    /// A line started with no network has kept failures at most: they are
    /// let go when one comes.
    #[test]
    fn the_first_network_of_a_line_is_told_too() {
        let mut place = Place::default();
        assert_eq!(place.look(None, false, unasked), Found::Same);
        assert_eq!(place.look(Some(HOME), false, unasked), Found::Another);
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
