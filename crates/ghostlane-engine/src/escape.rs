//! The way out past a tunnel. When the machine's default route is a tunnel
//! that leads back to this engine, the engine's own sockets must not follow
//! it: each socket but loopback's is bound, before it connects, to the
//! interface the session names (`bind.interface`). How a socket is bound is
//! the system's business, one file per system: `escape_linux.rs`,
//! `escape_macos.rs`, `escape_windows.rs`.
//!
//! Both halves use one [`Escape`]: the core through
//! [`Escape::core_protector`], the room through [`Escape::bind`]. Loopback is
//! left out in one place, [`Escape::bind`]: a socket whose opener says it
//! goes to 127.0.0.0/8, ::1 or a mapped loopback address is never handed to
//! the system's [`Binder`] (bound to an interface, it could not reach the
//! room's port on loopback). A socket whose peer is not said is bound.
//!
//! There are programs on Windows that take over the connections of others (the
//! web protection of an antivirus, a filter, a program that sends others
//! through a proxy). They turn each back to themselves on loopback, where a
//! bound socket cannot go. [`Escape::refused`] finds it out, lets the dial be
//! made once more unbound where that is safe, and says it in words where not.
//! Not safe is what would come back here and be dialled again without end:
//! through the tunnel this engine carries, or straight to its own port, where
//! the other program sends whatever it takes over to that.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use xray_core_rs::ConnectionRegistry;
use xray_transport::{SocketHandle, SocketProtector};

use crate::events::{Event, Events, Level};
use crate::moves::address_towards;
use crate::session::Bind;
use crate::Failure;

/// What is said of a connection that another program took over. The app
/// looks for these words (`OlcrtcFailure.kt`) and shows its own, in the
/// person's language: a change here is a change there.
pub const TAKEN_OVER: &str =
    "another program on this computer takes over the connections of ghostlane-engine";

/// `WSAEADDRNOTAVAIL`, Windows' word for an address a socket cannot use.
const NOT_AVAILABLE: i32 = 10049;

/// So many flows to one target at once are one connection that comes back here
/// each time it is let through. Its target is the peer's address, or the name
/// sniffed in what this engine sends there.
const LED_BACK: usize = 256;

/// A socket as the system names it: a file descriptor on Unix, a `SOCKET`
/// on Windows.
pub type RawSocket = i64;

/// What a system's file gives: the binding of one socket.
pub trait Binder: Send + Sync {
    /// Binds `socket`, which has not connected or sent yet, to the way out.
    ///
    /// # Errors
    /// The system's refusal; the socket is then not used.
    fn bind(&self, socket: RawSocket) -> io::Result<()>;
}

/// A session's way out.
#[derive(Clone)]
pub struct Escape {
    interface: String,
    binder: Arc<dyn Binder>,
    events: Option<Events>,
    shared: Arc<Shared>,
}

/// What the clones of a way out have in common.
#[derive(Default)]
struct Shared {
    /// The flows of the session's core.
    flows: OnceLock<Arc<ConnectionRegistry>>,
    /// What the log was told of connections taken over: each once a session.
    told_let_through: AtomicBool,
    told_stuck: AtomicBool,
}

impl Escape {
    /// Opens the way out the session names and prints `bound`.
    ///
    /// # Errors
    /// `bind` when the interface cannot be used, `unsupported` when this
    /// build has no escape for the system.
    pub fn open(bind: &Bind, events: &Events) -> Result<Self, Failure> {
        let binder = system(bind, events)?;
        events.emit(&Event::Bound {
            interface: bind.interface.clone(),
        });
        Ok(Self {
            events: Some(events.clone()),
            ..Self::with_binder(bind.interface.clone(), binder)
        })
    }

    /// A way out by `interface` over `binder`: what [`Self::open`] makes of
    /// the system's binder, and what a test makes of a stand-in. Prints
    /// nothing.
    #[must_use]
    pub fn with_binder(interface: impl Into<String>, binder: Arc<dyn Binder>) -> Self {
        Self {
            interface: interface.into(),
            binder,
            events: None,
            shared: Arc::default(),
        }
    }

    /// The session's core runs, and these are its flows.
    pub fn carries(&self, flows: Arc<ConnectionRegistry>) {
        // A session has one core.
        let _ = self.shared.flows.set(flows);
    }

    /// The interface's name.
    #[must_use]
    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// Binds one socket, which will connect or send to `peer` when the
    /// opener knows it, unless that is a loopback address: such a socket is
    /// left as it is.
    ///
    /// # Errors
    /// The system's refusal.
    pub fn bind(&self, socket: RawSocket, peer: Option<SocketAddr>) -> io::Result<()> {
        if peer.is_some_and(|peer| peer.ip().to_canonical().is_loopback()) {
            return Ok(());
        }
        self.binder.bind(socket)
    }

    /// Asked when the system refused to connect a bound TCP socket to `peer`
    /// with `refusal`. `Ok`: another program takes the connection over, and a
    /// socket that is not bound goes out through it.
    ///
    /// Windows refuses a bound socket on the way to loopback with
    /// `WSAEADDRNOTAVAIL`. It says the same of a peer the interface has no way
    /// to (an IPv6 address without IPv6), so the way is asked of a datagram
    /// socket, which these programs leave alone.
    ///
    /// The other program dials the peer itself, by the machine's routes.
    /// Where they lead out as a bound socket does, that is as good as one.
    /// Where they lead into the tunnel this engine carries, its connection
    /// would come back here and be dialled again, without end. So it is where
    /// that program sends what it takes over to this engine's own port, which
    /// shows only once it came back.
    ///
    /// # Errors
    /// [`TAKEN_OVER`] in the last two cases, else `refusal` as it is.
    pub fn refused(&self, peer: SocketAddr, refusal: io::Error) -> io::Result<()> {
        let way = |bound: bool| address_towards(peer.ip(), bound.then_some(self)).ok();
        let found = match judge(peer, &refusal, way) {
            Found::LetThrough if self.is_led_back() => Found::Stuck,
            found => found,
        };
        self.answer(found, refusal)
    }

    fn is_led_back(&self) -> bool {
        let flows = self.shared.flows.get();
        flows.is_some_and(|flows| flows.one_target_has(LED_BACK))
    }

    fn answer(&self, found: Found, refusal: io::Error) -> io::Result<()> {
        match found {
            Found::Refusal => Err(refusal),
            Found::LetThrough => {
                self.say_once(&self.shared.told_let_through, Level::Info, let_through);
                Ok(())
            }
            Found::Stuck => {
                self.say_once(&self.shared.told_stuck, Level::Warning, advice);
                // Not the refusal's kind, which says that there is no way.
                Err(io::Error::other(format!("{TAKEN_OVER}: {refusal}")))
            }
        }
    }

    fn say_once(&self, told: &AtomicBool, level: Level, line: impl FnOnce() -> String) {
        if let Some(events) = &self.events {
            if !told.swap(true, Ordering::Relaxed) {
                events.log(level, line());
            }
        }
    }

    /// The same binding as the core's socket protector: told the peer by
    /// the core's openers that know it, so its loopback sockets are left as
    /// they are too.
    #[must_use]
    pub fn core_protector(&self) -> Arc<dyn SocketProtector> {
        Arc::new(CoreProtector(self.clone()))
    }
}

#[cfg(target_os = "linux")]
use crate::escape_linux::open as system;
#[cfg(target_os = "macos")]
use crate::escape_macos::open as system;
#[cfg(windows)]
use crate::escape_windows::open as system;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn system(bind: &Bind, events: &Events) -> Result<Arc<dyn Binder>, Failure> {
    let _ = (bind, events);
    Err(Failure::unsupported(
        "binding sockets to an interface is not built for this system",
    ))
}

/// What the system's refusal to connect a bound TCP socket is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// What it says.
    Refusal,
    /// Another program takes the connection over, and may.
    LetThrough,
    /// Another program takes the connection over, and its own would come back
    /// to this engine.
    Stuck,
}

/// `way` is the address a datagram to the peer leaves from, bound or not, and
/// `None` where there is no way.
fn judge(peer: SocketAddr, refusal: &io::Error, way: impl Fn(bool) -> Option<IpAddr>) -> Found {
    // The system has the same word for port 0, which is nobody's.
    if refusal.raw_os_error() != Some(NOT_AVAILABLE) || peer.port() == 0 {
        return Found::Refusal;
    }
    match way(true) {
        None => Found::Refusal,
        bound if bound == way(false) => Found::LetThrough,
        Some(_) => Found::Stuck,
    }
}

/// [`TAKEN_OVER`] where that is no obstacle, for the log.
fn let_through() -> String {
    format!("{TAKEN_OVER}: they go out through it")
}

/// [`TAKEN_OVER`] with what to do about it, for the log.
fn advice() -> String {
    let program = std::env::current_exe().map_or_else(
        |_| "ghostlane-engine".to_owned(),
        |path| path.display().to_string(),
    );
    format!("{TAKEN_OVER} (an antivirus or a proxy program, for example): add {program} to its exceptions")
}

struct CoreProtector(Escape);

impl SocketProtector for CoreProtector {
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        self.0.bind(socket.raw(), None)
    }

    fn protect_to(&self, socket: SocketHandle, peer: SocketAddr) -> io::Result<()> {
        self.0.bind(socket.raw(), Some(peer))
    }

    /// Leaves `socket` as it is, so that it is not bound.
    fn protect_again(
        &self,
        _: SocketHandle,
        peer: SocketAddr,
        refusal: io::Error,
    ) -> io::Result<()> {
        self.0.refused(peer, refusal)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use super::*;

    struct Leaves;

    impl Binder for Leaves {
        fn bind(&self, _: RawSocket) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct Page(Arc<Mutex<Vec<u8>>>);

    impl Write for Page {
        fn write(&mut self, line: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(line)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn not_available() -> io::Error {
        io::Error::from_raw_os_error(NOT_AVAILABLE)
    }

    #[test]
    fn a_refusal_where_there_is_a_way_is_a_connection_taken_over() {
        let card = Some(IpAddr::from([192, 0, 2, 7]));
        let tunnel = Some(IpAddr::from([198, 18, 0, 1]));
        let peer = SocketAddr::from(([203, 0, 113, 5], 443));
        for (bound, free, found) in [
            (card, card, Found::LetThrough),
            (card, tunnel, Found::Stuck),
            (card, None, Found::Stuck),
            (None, tunnel, Found::Refusal),
            (None, None, Found::Refusal),
        ] {
            let way = |held: bool| if held { bound } else { free };
            let said = judge(peer, &not_available(), way);
            assert_eq!(said, found, "{bound:?} {free:?}");
        }
        // No network, timed out, refused by the peer, refused by a firewall.
        for other in [10051, 10060, 10061, 10013] {
            let refusal = io::Error::from_raw_os_error(other);
            let way = |_: bool| panic!("{other} says enough");
            assert_eq!(judge(peer, &refusal, way), Found::Refusal);
        }
        let nobody = SocketAddr::new(peer.ip(), 0);
        let way = |_: bool| card;
        assert_eq!(judge(nobody, &not_available(), way), Found::Refusal);
    }

    /// A dial that may go out through the other program is made once more;
    /// one that may not ends with the words the app looks for. The log is
    /// told of each once a session, by whichever half met it first.
    #[test]
    fn a_connection_taken_over_goes_through_or_is_said_in_words() {
        let page = Page::default();
        let escape = Escape {
            events: Some(Events::to(Box::new(page.clone()))),
            ..Escape::with_binder("lo", Arc::new(Leaves))
        };
        // Loopback, because a socket there leaves by the same address, bound
        // or not, on any machine.
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        for _ in 0..3 {
            let half = escape.clone();
            half.refused(peer, not_available()).unwrap();
            let said = half.answer(Found::Stuck, not_available()).unwrap_err();
            assert_eq!(said.kind(), io::ErrorKind::Other);
            assert_eq!(
                said.to_string(),
                format!("{TAKEN_OVER}: {}", not_available())
            );
        }
        let said = escape.refused(peer, io::ErrorKind::ConnectionRefused.into());
        assert_eq!(
            said.unwrap_err().to_string(),
            io::Error::from(io::ErrorKind::ConnectionRefused).to_string()
        );

        let page = String::from_utf8(page.0.lock().unwrap().clone()).unwrap();
        let program = std::env::current_exe().unwrap();
        let lines: Vec<serde_json::Value> = page
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{page}");
        for (line, level, end) in [
            (&lines[0], "info", "they go out through it"),
            (&lines[1], "warning", program.to_str().unwrap()),
        ] {
            assert_eq!(line["source"], "engine");
            assert_eq!(line["level"], level);
            let line = line["line"].as_str().unwrap();
            assert!(line.starts_with(TAKEN_OVER), "{line}");
            assert!(line.contains(end), "{line}");
        }
    }
}
