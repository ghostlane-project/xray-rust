//! An interface of Linux, by its name.
//!
//! Whoever may do so makes the interface, its addresses and its routes, and
//! leaves it to a user (`ip tuntap add dev NAME mode tun user USER`). A
//! process of that user takes it and gives it back without any right of its
//! own; meanwhile the interface stays, and what it is sent is lost.

use std::ffi::CString;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixDatagram;

use super::descriptor::{Descriptor, Framing};

/// The size of a `virtio_net_hdr` without what later kernels add to it.
const HEADER: u8 = 10;

/// The number the system has for the interface `name`.
///
/// # Errors
/// `NotFound` when there is none of this name.
pub fn index(name: &str) -> io::Result<u32> {
    let name = CString::new(name)?;
    // SAFETY: a string that ends, and lives until the call returns.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::ErrorKind::NotFound.into()),
        index => Ok(index),
    }
}

impl Descriptor {
    /// Takes the interface `name`, which is there already, with segments of
    /// TCP as large as the programs send them.
    ///
    /// # Errors
    /// `NotFound` when there is no such interface, `ResourceBusy` while
    /// somebody has it, `PermissionDenied` when it is left to another user,
    /// and what else the system says.
    pub fn attach(name: &str) -> io::Result<Self> {
        let index_before = index(name)?;
        let file: OwnedFd = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")?
            .into();
        let mut request = request(name)?;
        request.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as libc::c_short;
        control(file.as_raw_fd(), libc::TUNSETIFF, &mut request)?;
        // One that has the right to is given a new interface when the one it
        // names has just gone.
        if index(name)? != index_before {
            return Err(io::ErrorKind::NotFound.into());
        }
        // The interface keeps what it was told before.
        control(
            file.as_raw_fd(),
            libc::TUNSETVNETHDRSZ,
            &mut libc::c_int::from(HEADER),
        )?;
        let large = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
        // SAFETY: this one takes its argument as a number.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETOFFLOAD, large) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mtu = mtu(name)?;
        Self::new(file, Framing::Virtio(HEADER), mtu)
    }
}

/// The largest packet of the interface `name`.
fn mtu(name: &str) -> io::Result<usize> {
    let mut request = request(name)?;
    control(
        UnixDatagram::unbound()?.as_raw_fd(),
        // Its type is not the same in every library of C.
        libc::SIOCGIFMTU as libc::Ioctl,
        &mut request,
    )?;
    // SAFETY: the kernel has written the number of this request.
    let mtu = unsafe { request.ifr_ifru.ifru_mtu };
    usize::try_from(mtu).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn request(name: &str) -> io::Result<libc::ifreq> {
    // SAFETY: the kernel's structure is one of plain numbers.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= request.ifr_name.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    Ok(request)
}

fn control<T>(file: RawFd, what: libc::Ioctl, argument: &mut T) -> io::Result<()> {
    // SAFETY: the descriptor is open, and `argument` is what the kernel reads
    // or writes for `what`.
    if unsafe { libc::ioctl(file, what, std::ptr::from_mut(argument)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
