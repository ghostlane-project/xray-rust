//! The system's tunnel, served by the session's core: what the programs of
//! the machine send into the interface is carried from here, without a proxy
//! and a second program in between.
//!
//! The engine that runs a session does not make the interface. Whoever has the
//! right to makes it, gives it its addresses and routes, and leaves it to the
//! user the engine runs as. On Windows, where an interface goes with who made
//! it, that is another run of this program ([`crate::interface`]); on a Mac its
//! maker hands it over (`handed.rs`). The engine takes it as soon as it is there
//! and says so in a `tunnel` event. When it is gone the engine says that too,
//! and waits for another of the name. An interface that outlives its engine
//! loses what it is sent meanwhile: nothing leaves by another way.

#[cfg(unix)]
mod handed;

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use ghostlane_tunnel::device::Device;
use ghostlane_tunnel::{Arrivals, Tunnel};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::events::{Event, Level};
use crate::{session, Ctx, Failure};

/// How often it is looked whether the interface is there.
const EVERY: Duration = Duration::from_millis(100);
/// How often it is looked whether the interface that was taken still is.
#[cfg(target_os = "linux")]
const STILL: Duration = Duration::from_secs(1);
/// How long an interface may refuse before it is said: whoever makes it has
/// it for a moment.
const REFUSING: Duration = Duration::from_secs(2);

/// What is said of a core half that has nothing to serve the tunnel with.
pub(crate) const NO_INBOUND: &str =
    "the session names a `tunnel`, and its `core` has no `tun` inbound to serve it";

/// Whether this build serves the system's tunnel that `tunnel` names.
///
/// # Errors
/// [`crate::events::FailureCode::Unsupported`] when it does not.
pub fn supported(tunnel: &session::Tunnel) -> Result<(), Failure> {
    let refusal = match &tunnel.socket {
        None if cfg!(any(target_os = "linux", windows)) => return Ok(()),
        Some(_) if cfg!(unix) => return Ok(()),
        None => "this system's tunnel is handed over by its maker: the session's `tunnel` needs a `socket`",
        Some(_) => "this build takes no tunnel from a `socket`",
    };
    Err(Failure::unsupported(refusal))
}

/// An interface that was taken.
struct Taken {
    device: Box<dyn Device>,
    mtu: usize,
    /// Resolves when the interface is no more. Its packets end then, and not
    /// every system says so to who waits for one.
    gone: Pin<Box<dyn Future<Output = ()> + Send>>,
}

fn take(tunnel: &session::Tunnel) -> io::Result<Taken> {
    let taken = match &tunnel.socket {
        #[cfg(unix)]
        Some(socket) => handed::take(socket, &tunnel.interface),
        // Refused before it is asked for ([`supported`]).
        #[cfg(not(unix))]
        Some(_) => Err(io::ErrorKind::Unsupported.into()),
        None => take_by_name(&tunnel.interface),
    }?;
    served(taken.mtu)?;
    Ok(taken)
}

/// Whether an interface of this MTU can be served.
fn served(mtu: usize) -> io::Result<()> {
    if mtu < ghostlane_tunnel::SMALLEST_MTU {
        return Err(io::Error::other(format!("an MTU of {mtu}")));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn take_by_name(name: &str) -> io::Result<Taken> {
    let device = ghostlane_tunnel::device::Descriptor::attach(name)?;
    let index = ghostlane_tunnel::device::index(name)?;
    let name = name.to_owned();
    Ok(Taken {
        mtu: device.mtu(),
        device: Box::new(device),
        gone: Box::pin(async move {
            while ghostlane_tunnel::device::index(&name).is_ok_and(|now| now == index) {
                tokio::time::sleep(STILL).await;
            }
        }),
    })
}

/// Who waits for a packet of an adapter that goes is told.
#[cfg(windows)]
fn take_by_name(name: &str) -> io::Result<Taken> {
    let device = ghostlane_tunnel::device::Wintun::attach(name)?;
    Ok(Taken {
        mtu: device.mtu(),
        device: Box::new(device),
        gone: Box::pin(std::future::pending()),
    })
}

// Refused before it is asked for ([`supported`]).
#[cfg(not(any(target_os = "linux", windows)))]
fn take_by_name(_name: &str) -> io::Result<Taken> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Takes the interface on a thread of its own: its maker may let the engine
/// wait.
fn go_for(tunnel: &session::Tunnel) -> JoinHandle<io::Result<Taken>> {
    let tunnel = tunnel.clone();
    tokio::task::spawn_blocking(move || take(&tunnel))
}

/// The tunnel of a running session.
pub(crate) struct Served {
    tunnel: session::Tunnel,
    /// The first attempt, until it is looked at.
    first: Mutex<Option<JoinHandle<io::Result<Taken>>>>,
    tunnels: UnboundedSender<(Tunnel, Arrivals)>,
    ctx: Ctx,
}

impl Served {
    /// The interface that `tunnel` names, for the core that takes `tunnels`.
    /// It is gone for now, while the core has yet to start: once taken it
    /// keeps what programs send into it until that is read.
    pub(crate) fn new(
        tunnel: &session::Tunnel,
        tunnels: UnboundedSender<(Tunnel, Arrivals)>,
        ctx: &Ctx,
    ) -> Self {
        Self {
            tunnel: tunnel.clone(),
            first: Mutex::new(Some(go_for(tunnel))),
            tunnels,
            ctx: ctx.clone(),
        }
    }

    /// Takes the interface each time it is there, for as long as this is
    /// polled.
    pub(crate) async fn follow(&self) -> Infallible {
        loop {
            let taken = self.take().await;
            let options = xray_core_rs::tunnel_options(taken.mtu);
            let (tunnel, arrivals) = Tunnel::new(taken.device, &options);
            // Refused only by a core that has stopped, and this with it.
            let _ = self.tunnels.send((tunnel.clone(), arrivals));
            self.tell(true);
            tokio::select! {
                () = tunnel.closed() => {}
                () = taken.gone => tunnel.close(),
            }
            self.tell(false);
            // One that goes as soon as it is taken is not taken without end.
            tokio::time::sleep(EVERY).await;
        }
    }

    fn tell(&self, taken: bool) {
        self.ctx.events.emit(&Event::Tunnel {
            interface: self.tunnel.interface.clone(),
            taken,
        });
    }

    /// Waits for the interface, and says once why it cannot be had.
    async fn take(&self) -> Taken {
        let mut refusing = None;
        let mut said = String::new();
        let mut first = self
            .first
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        loop {
            let taken = first.take().unwrap_or_else(|| go_for(&self.tunnel)).await;
            match taken.unwrap_or_else(|error| Err(io::Error::other(error))) {
                Ok(taken) => return taken,
                Err(error) if error.kind() == io::ErrorKind::NotFound => refusing = None,
                Err(error) => {
                    let why = error.to_string();
                    let since = *refusing.get_or_insert_with(Instant::now);
                    if since.elapsed() >= REFUSING && why != said {
                        let name = &self.tunnel.interface;
                        let line = format!("the interface {name} cannot be taken: {why}");
                        self.ctx.events.log(Level::Warning, line);
                        said = why;
                    }
                }
            }
            tokio::time::sleep(EVERY).await;
        }
    }
}
