//! The system's tunnel, handed to the core as a file descriptor.

use super::*;
use ghostlane_tunnel::{Arrivals, Traffic, Tunnel};

/// Where the tunnels go that a core serves, and what the last one carries.
pub(crate) struct Tunnels {
    sender: tokio::sync::mpsc::UnboundedSender<(Tunnel, Arrivals)>,
    traffic: Arc<Traffic>,
}

/// Has the config's `tun` inbound serve the system's tunnel behind `fd`
/// (ABI 1.22, `TUNNEL`): the programs' connections and datagrams are carried
/// like what comes to a proxy's port, with no proxy in between.
///
/// Call it with the config loaded, the first time before `xray_core_start`;
/// an `fd` of -1 says there that a tunnel will come. Each later call, also
/// while the core runs, puts another tunnel in the place of the one before,
/// whose connections end.
///
/// The core works on a duplicate of `fd`, which it closes when it stops or
/// takes the next tunnel; `fd` stays the caller's to close. It is made not to
/// block. `packet_format` is one of `xray_core_set_tun_fd`'s, which this call
/// does not go with, and `mtu` the interface's, 1280 to 65535.
///
/// # Safety
///
/// `handle` must either be null or a pointer returned by `xray_core_new` that
/// has not been freed, and this lifecycle call must not race other handle
/// calls. If `error` is non-null, it must point to an initialized
/// `*mut XrayError` value that is either null or a live error pointer returned
/// by this library. This function may free and replace that error pointer.
#[no_mangle]
pub unsafe extern "C" fn xray_core_serve_tunnel(
    handle: *mut XrayCoreHandle,
    fd: c_int,
    packet_format: c_int,
    mtu: u32,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            clear_error(error);
            let Some(handle) = handle.as_mut() else {
                set_error(error, XrayStatus::NullArgument, "core handle is null");
                return XrayStatus::NullArgument;
            };
            match serve(handle, fd, packet_format, mtu) {
                Ok(()) => XrayStatus::Ok,
                Err((status, why)) => {
                    set_error(error, status, why);
                    status
                }
            }
        })
    }
}

fn serve(
    handle: &mut XrayCoreHandle,
    fd: c_int,
    packet_format: c_int,
    mtu: u32,
) -> Result<(), (XrayStatus, String)> {
    let format = XrayTunFdPacketFormat::try_from(packet_format)
        .map_err(|why| (XrayStatus::InvalidArgument, why.to_owned()))?;
    if !(1280..=65535).contains(&mtu) {
        let why = "the tunnel's MTU must be 1280 to 65535";
        return Err((XrayStatus::InvalidArgument, why.to_owned()));
    }
    let Some(core) = handle.core.as_mut() else {
        let why = "core config is not loaded";
        return Err((XrayStatus::CoreNotLoaded, why.to_owned()));
    };
    let failed = |why: String| (XrayStatus::RuntimeError, why);
    if handle.tun_fd_config.is_some() || handle.tun_fd_runtime.is_some() {
        return Err(failed("the core reads a tun fd already".into()));
    }
    let tunnels = match &mut handle.tunnels {
        Some(tunnels) => tunnels,
        none => none.insert(Tunnels {
            sender: core.serve_tunnels().ok_or_else(|| {
                failed("a tunnel needs a tun inbound, and its first call before the start".into())
            })?,
            traffic: Arc::default(),
        }),
    };
    if fd < 0 {
        return Ok(());
    }
    let (tunnel, arrivals) = open(handle.runtime.handle(), fd, format, mtu as usize)
        .map_err(|why| failed(format!("the tunnel's fd: {why}")))?;
    let traffic = tunnel.traffic();
    tunnels
        .sender
        .send((tunnel, arrivals))
        .map_err(|_| failed("the core has stopped".into()))?;
    tunnels.traffic = traffic;
    Ok(())
}

/// Reads what the last tunnel of `xray_core_serve_tunnel` has carried so far
/// (ABI 1.22, `TUNNEL`): how many packets the programs sent, how many bytes
/// these were with their headers, and how many bytes the programs were sent.
/// All are 0 when there was no tunnel yet.
///
/// # Safety
///
/// `handle` must either be null or a pointer returned by `xray_core_new` that
/// has not been freed, and this call must not race its lifecycle calls.
/// `packets`, `sent` and `received` must each be null or point to a writable
/// `u64`. If `error` is non-null, it must point to an initialized
/// `*mut XrayError` value that is either null or a live error pointer returned
/// by this library. This function may free and replace that error pointer.
#[no_mangle]
pub unsafe extern "C" fn xray_core_tunnel_traffic(
    handle: *mut XrayCoreHandle,
    packets: *mut u64,
    sent: *mut u64,
    received: *mut u64,
    error: *mut *mut XrayError,
) -> XrayStatus {
    unsafe {
        ffi_status(error, || {
            clear_error(error);
            let traffic = handle.as_ref().and_then(|handle| handle.tunnels.as_ref());
            let traffic = traffic.map(|tunnels| &tunnels.traffic);
            for (out, read) in [
                (packets, Traffic::packets as fn(&Traffic) -> u64),
                (sent, Traffic::sent),
                (received, Traffic::received),
            ] {
                if let Some(out) = out.as_mut() {
                    *out = traffic.map_or(0, |traffic| read(traffic));
                }
            }
            if handle.is_null() {
                set_error(error, XrayStatus::NullArgument, "core handle is null");
                return XrayStatus::NullArgument;
            }
            XrayStatus::Ok
        })
    }
}

#[cfg(unix)]
fn open(
    runtime: &tokio::runtime::Handle,
    fd: c_int,
    format: XrayTunFdPacketFormat,
    mtu: usize,
) -> std::io::Result<(Tunnel, Arrivals)> {
    use ghostlane_tunnel::device::{Descriptor, Framing};
    use ghostlane_tunnel::Options;
    use std::os::fd::{FromRawFd, OwnedFd};
    use xray_transport::{memory_class, MemoryClass};

    // SAFETY: a call on plain numbers, which refuses one that is no open
    // descriptor.
    let own = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if own < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the kernel has just made it, for nobody else.
    let own = unsafe { OwnedFd::from_raw_fd(own) };
    let framing = match format {
        XrayTunFdPacketFormat::RawIp => Framing::None,
        XrayTunFdPacketFormat::DarwinUtun => Framing::Family,
    };
    let options = match memory_class() {
        MemoryClass::Constrained => Options::phone(mtu),
        MemoryClass::Standard => Options::new(mtu),
    };
    let _context = runtime.enter();
    let device = Descriptor::new(own, framing, mtu)?;
    Ok(Tunnel::new(Box::new(device), &options))
}

#[cfg(not(unix))]
fn open(
    _runtime: &tokio::runtime::Handle,
    _fd: c_int,
    _format: XrayTunFdPacketFormat,
    _mtu: usize,
) -> std::io::Result<(Tunnel, Arrivals)> {
    Err(std::io::ErrorKind::Unsupported.into())
}
