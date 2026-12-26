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
//! A bound socket cannot be turned back to this machine either, and there
//! are programs on Windows that do that to the connections of others.
//! [`Escape::refused`] finds it out and says it in words.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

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
    /// Whether the log was told of a connection taken over: once a session.
    told: Arc<AtomicBool>,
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
            told: Arc::default(),
        }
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

    /// The error a dial to `peer` ends with when the system refused to
    /// connect a bound TCP socket with `error`: [`TAKEN_OVER`] when that is
    /// why, else `error` as it is.
    ///
    /// The web protection of an antivirus, a filter or a program that sends
    /// others through a proxy takes a connection over by turning it back to
    /// itself on loopback. A socket bound to an interface cannot go there,
    /// and Windows refuses it with `WSAEADDRNOTAVAIL`. It says the same of a
    /// peer the interface has no way to (an IPv6 address without IPv6), so
    /// the way is asked of a datagram socket, which these programs leave
    /// alone.
    #[must_use]
    pub fn refused(&self, peer: SocketAddr, error: io::Error) -> io::Error {
        let taken_over = taken_over(&error, || address_towards(peer, Some(self)).is_ok());
        if !taken_over {
            return error;
        }
        if let Some(events) = &self.events {
            if !self.told.swap(true, Ordering::Relaxed) {
                events.log(Level::Warning, advice());
            }
        }
        io::Error::new(error.kind(), format!("{TAKEN_OVER}: {error}"))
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

/// Whether `error`, the system's of a bound TCP socket, says that another
/// program took the connection over: there is a way to the peer, and the
/// socket was refused all the same.
fn taken_over(error: &io::Error, there_is_a_way: impl FnOnce() -> bool) -> bool {
    error.raw_os_error() == Some(NOT_AVAILABLE) && there_is_a_way()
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

    fn refused(&self, peer: SocketAddr, error: io::Error) -> io::Error {
        self.0.refused(peer, error)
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
    fn only_a_refusal_where_there_is_a_way_is_a_connection_taken_over() {
        assert!(taken_over(&not_available(), || true));
        assert!(!taken_over(&not_available(), || false));
        // No network, timed out, refused by the peer, refused by a firewall.
        for other in [10051, 10060, 10061, 10013] {
            let error = io::Error::from_raw_os_error(other);
            assert!(!taken_over(&error, || panic!("{other} says enough")));
        }
    }

    /// Every such dial ends with the words the app looks for; the log is told
    /// once a session what to do, by whichever half met it first.
    #[test]
    fn a_connection_taken_over_is_said_in_words() {
        let page = Page::default();
        let escape = Escape {
            events: Some(Events::to(Box::new(page.clone()))),
            ..Escape::with_binder("lo", Arc::new(Leaves))
        };
        // Loopback, because there is a way there on any machine.
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        for _ in 0..3 {
            let said = escape.clone().refused(peer, not_available());
            assert_eq!(said.kind(), not_available().kind());
            assert_eq!(
                said.to_string(),
                format!("{TAKEN_OVER}: {}", not_available())
            );
        }
        let said = escape.refused(peer, io::ErrorKind::ConnectionRefused.into());
        assert_eq!(
            said.to_string(),
            io::Error::from(io::ErrorKind::ConnectionRefused).to_string()
        );

        let page = String::from_utf8(page.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = page.lines().collect();
        assert_eq!(lines.len(), 1, "{page}");
        let line: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(
            (&line["source"], &line["level"]),
            (&"engine".into(), &"warning".into())
        );
        let line = line["line"].as_str().unwrap();
        assert!(line.starts_with(TAKEN_OVER), "{line}");
        let program = std::env::current_exe().unwrap();
        assert!(line.contains(program.to_str().unwrap()), "{line}");
    }
}
