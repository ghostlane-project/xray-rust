//! A UDP socket whose datagrams cross to the system many at a time where it
//! takes them so. On Linux and Android a batch of datagrams of one size goes
//! in one call and the kernel cuts it (`UDP_SEGMENT`), and what came is read
//! many datagrams at a time (`recvmmsg`), those the kernel put together
//! (`UDP_GRO`) as they are. Elsewhere each is a call of its own.
//!
//! Every datagram for a socket that anybody may write to has its way looked up
//! by Linux, and its sender checked, and that is a tenth of what a download
//! costs where the kernel puts nothing together. For a sender who writes much
//! there is a second socket on the same port ([`Socket::beside`]) that is
//! connected to it: the kernel knows both from the last datagram.

use crate::pages::Pages;
use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    task::{ready, Context, Poll},
};
use tokio::{io::Interest, net::UdpSocket};

/// The bytes that go in one call at most: the kernel takes them as one
/// datagram, and an IPv4 packet holds no more.
pub(crate) const BATCH: usize = 65_507;
/// The datagrams a batch has at most, as many as every kernel cuts.
pub(crate) const CUTS: usize = 64;
/// The datagrams, or batches of them, that are read at once at most.
const MOST_SLOTS: usize = 32;

pub(crate) struct Socket {
    socket: UdpSocket,
    /// The one sender whose datagrams come to it, where it is connected.
    from: Option<SocketAddr>,
    /// How many datagrams go in one call: one after the system refused more.
    cuts: AtomicUsize,
}

impl Socket {
    pub(crate) fn new(socket: UdpSocket) -> Self {
        Self {
            cuts: AtomicUsize::new(system::prepare(&socket)),
            socket,
            from: None,
        }
    }

    /// One for what `from` sends to the port of this one, which has all the
    /// rest as before. `open` binds another socket to an address: the system
    /// shares a port among those of one user that all ask for it.
    #[cfg(target_os = "linux")]
    pub(crate) fn beside<E: From<io::Error>>(
        &self,
        from: SocketAddr,
        open: impl FnOnce(SocketAddr) -> Result<std::net::UdpSocket, E>,
    ) -> Result<Self, E> {
        socket2::SockRef::from(&self.socket).set_reuse_port(true)?;
        let socket = open(self.socket.local_addr()?)?;
        socket.connect(from)?;
        Ok(Self {
            from: Some(from),
            ..Self::new(UdpSocket::from_std(socket)?)
        })
    }

    /// The one sender whose datagrams come to it, if it has one.
    #[cfg(target_os = "linux")]
    pub(crate) fn from(&self) -> Option<SocketAddr> {
        self.from
    }

    /// Sends the datagrams in `batch`, of `size` bytes each but for the last,
    /// which may be shorter. How many bytes of it are done with, sent or, as
    /// on any way, lost where the system refuses a datagram; fewer than all
    /// when the socket has no room for the next one.
    pub(crate) fn try_send(&self, batch: &[u8], size: usize, to: SocketAddr) -> usize {
        if batch.is_empty() {
            let _ = self.socket.try_send_to(batch, to);
        }
        let mut done = 0;
        while done < batch.len() {
            let cuts = self.cuts.load(Ordering::Relaxed).min((BATCH / size).max(1));
            let rest = &batch[done..];
            let part = &rest[..rest.len().min(cuts * size)];
            let sent = if part.len() > size {
                self.socket.try_io(Interest::WRITABLE, || {
                    system::send_cut(&self.socket, part, size, to)
                })
            } else {
                self.socket.try_send_to(part, to)
            };
            match sent {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if part.len() > size && system::cuts_no_more(&error) => {
                    // A device without checksums, a kernel that knows no
                    // better, or a way for smaller packets.
                    self.cuts.store(1, Ordering::Relaxed);
                }
                _ => done += part.len(),
            }
        }
        done
    }

    /// Waits until the socket may have room again.
    pub(crate) async fn writable(&self) -> io::Result<()> {
        self.socket.writable().await
    }

    /// Reads what has come into `inbox`, as much as it takes at once.
    pub(crate) fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        inbox: &mut Inbox,
    ) -> Poll<io::Result<()>> {
        inbox.came.clear();
        loop {
            ready!(self.socket.poll_recv_ready(cx))?;
            let read = self.socket.try_io(Interest::READABLE, || {
                inbox.full = system::receive(&self.socket, self.from, inbox)?;
                if inbox.full {
                    Ok(())
                } else {
                    // There was no more. Said in here, no other call has to
                    // find that out, and what comes meanwhile is not missed.
                    Err(io::ErrorKind::WouldBlock.into())
                }
            });
            match read {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if !inbox.came.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                }
                read => return Poll::Ready(read),
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &UdpSocket {
        &self.socket
    }
}

/// Datagrams of one sender, one behind another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Came {
    pub(crate) from: SocketAddr,
    /// Where they are in the inbox, together.
    pub(crate) at: usize,
    pub(crate) len: usize,
    /// How long each is; the last may be shorter.
    pub(crate) size: usize,
}

/// What was read at once, in memory that is there while something comes.
pub(crate) struct Inbox {
    slots: usize,
    memory: Option<Pages>,
    came: Vec<Came>,
    full: bool,
}

impl Inbox {
    /// One that takes `slots` datagrams at once, or batches of them.
    pub(crate) fn new(slots: usize) -> Self {
        Self {
            slots: slots.clamp(1, MOST_SLOTS),
            memory: None,
            came: Vec::new(),
            full: false,
        }
    }

    /// Whether as much came as is read at once: there may be more.
    pub(crate) fn is_full(&self) -> bool {
        self.full
    }

    /// What came, and the memory it is in.
    pub(crate) fn came(&mut self) -> (&[Came], &mut [u8]) {
        match &mut self.memory {
            Some(memory) => (&self.came, memory.as_mut_slice()),
            None => (&[], &mut []),
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.memory.as_ref().map_or(&[], Pages::as_slice)
    }

    /// Takes datagrams that `read` writes one at a time, as long as there are
    /// some: how long each is, and from whom.
    pub(crate) fn poll_each(
        &mut self,
        mut read: impl FnMut(&mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>>,
    ) -> Poll<io::Result<()>> {
        self.came.clear();
        let memory = Self::memory(&mut self.memory, self.slots);
        for (index, slot) in memory.chunks_exact_mut(system::APART).enumerate() {
            match read(&mut slot[..system::SLOT]) {
                Poll::Ready(Ok((len, from))) => self.came.push(Came {
                    from,
                    at: index * system::APART,
                    len,
                    size: len,
                }),
                // What came counts. An error that stays is there again.
                _ if !self.came.is_empty() => break,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.full = self.came.len() == self.slots;
        Poll::Ready(Ok(()))
    }

    /// Gives the memory back until something comes again.
    pub(crate) fn rest(&mut self) {
        self.memory = None;
        self.came = Vec::new();
    }

    fn memory(memory: &mut Option<Pages>, slots: usize) -> &mut [u8] {
        memory
            .get_or_insert_with(|| Pages::new(slots * system::APART))
            .as_mut_slice()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod system {
    use super::{Came, Inbox, CUTS, MOST_SLOTS};
    use socket2::{MsgHdr, SockAddr, SockAddrStorage, SockRef};
    use std::{
        io::{self, IoSlice},
        mem::{self, MaybeUninit},
        net::SocketAddr,
        os::fd::AsRawFd,
    };
    use tokio::net::UdpSocket;

    /// Room for as much as the kernel puts together.
    pub(super) const SLOT: usize = 65_536;
    /// From one to the next. What begins at the same place in every page has
    /// the same few places in the processor's first cache, and a look at a
    /// time would not fit there.
    pub(super) const APART: usize = SLOT + 2048;
    pub(super) fn apart() -> usize { SLOT + xray_transport::lab_knob!("GL_APART", 2048) }

    // `linux/udp.h`; the libc crate has not both of them for Android.
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;

    /// The kernel's `struct cmsghdr`: a length, a level and a type, and what
    /// is said, up to a whole word.
    const WORD: usize = mem::size_of::<usize>();
    const HEAD: usize = WORD + 2 * mem::size_of::<libc::c_int>();
    const CONTROL: usize = HEAD + 8;

    /// Has the kernel put together what it can of what comes. How many
    /// datagrams it cuts out of one call.
    pub(super) fn prepare(socket: &UdpSocket) -> usize {
        let set = |name: libc::c_int, value: libc::c_int| {
            // SAFETY: the option's value is an int, which lives for the call.
            let set = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_UDP,
                    name,
                    (&raw const value).cast(),
                    mem::size_of_val(&value) as libc::socklen_t,
                )
            };
            set == 0
        };
        let _ = set(UDP_GRO, 1);
        if since_4_18() && set(UDP_SEGMENT, 0) {
            CUTS
        } else {
            1
        }
    }

    /// Kernels cut since 4.18. Older ones of some phones take the option and
    /// do not.
    fn since_4_18() -> bool {
        // SAFETY: a structure of byte arrays, for which zeros are fine, that
        // `uname` fills with strings that end in a zero.
        let release = unsafe {
            let mut system: libc::utsname = mem::zeroed();
            if libc::uname(&mut system) != 0 {
                return false;
            }
            std::ffi::CStr::from_ptr(system.release.as_ptr()).to_owned()
        };
        is_4_18(&release.to_string_lossy())
    }

    pub(super) fn is_4_18(release: &str) -> bool {
        let mut numbers = release
            .split(|c: char| !c.is_ascii_digit())
            .map(|number| number.parse::<u32>().unwrap_or(0));
        let version = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
        version >= (4, 18)
    }

    /// Sends `batch` in one call, to be cut into datagrams of `size` bytes.
    pub(super) fn send_cut(
        socket: &UdpSocket,
        batch: &[u8],
        size: usize,
        to: SocketAddr,
    ) -> io::Result<usize> {
        let mut control = [0; CONTROL];
        let said = mem::size_of::<u16>();
        control[..WORD].copy_from_slice(&(HEAD + said).to_ne_bytes());
        control[WORD..WORD + 4].copy_from_slice(&libc::SOL_UDP.to_ne_bytes());
        control[WORD + 4..HEAD].copy_from_slice(&UDP_SEGMENT.to_ne_bytes());
        control[HEAD..HEAD + said].copy_from_slice(&(size as u16).to_ne_bytes());
        let to = SockAddr::from(to);
        let part = [IoSlice::new(batch)];
        let message = MsgHdr::new()
            .with_addr(&to)
            .with_buffers(&part)
            .with_control(&control[..HEAD + WORD]);
        SockRef::from(socket).sendmsg(&message, 0)
    }

    /// Whether the kernel said that it does not cut this batch.
    pub(super) fn cuts_no_more(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(libc::EIO | libc::EINVAL | libc::EMSGSIZE)
        )
    }

    /// Reads into every slot there is, all of it from `from` if there is but
    /// one sender. Whether something came to each, so that there may be more.
    pub(super) fn receive(
        socket: &UdpSocket,
        from: Option<SocketAddr>,
        inbox: &mut Inbox,
    ) -> io::Result<bool> {
        let slots = inbox.slots;
        let memory = Inbox::memory(&mut inbox.memory, slots);
        let mut names = [const { MaybeUninit::<SockAddrStorage>::uninit() }; MOST_SLOTS];
        let mut controls = [[0usize; CONTROL.div_ceil(WORD)]; MOST_SLOTS];
        let mut parts = [const { MaybeUninit::<libc::iovec>::uninit() }; MOST_SLOTS];
        let mut heads = [const { MaybeUninit::<libc::mmsghdr>::zeroed() }; MOST_SLOTS];
        for (index, slot) in memory.chunks_exact_mut(apart()).take(slots).enumerate() {
            let slot = &mut slot[..SLOT];
            let part = parts[index].write(libc::iovec {
                iov_base: slot.as_mut_ptr().cast(),
                iov_len: slot.len(),
            });
            // SAFETY: all zeros is a message without anything.
            let head = unsafe { &mut heads[index].assume_init_mut().msg_hdr };
            if from.is_none() {
                head.msg_name = names[index].as_mut_ptr().cast();
                head.msg_namelen = mem::size_of::<SockAddrStorage>() as libc::socklen_t;
            }
            head.msg_iov = part;
            head.msg_iovlen = 1;
            head.msg_control = controls[index].as_mut_ptr().cast();
            head.msg_controllen = mem::size_of_val(&controls[index]) as _;
        }
        // By its number: the libc crate has the function for glibc alone.
        // SAFETY: `slots` headers, each of which names a slot, a place for a
        // control message and, if any, one for an address of its own; all of
        // them outlive the call. The other arguments have the kernel's types.
        let count = unsafe {
            libc::syscall(
                libc::SYS_recvmmsg,
                socket.as_raw_fd(),
                heads.as_mut_ptr(),
                slots as libc::c_uint,
                0 as libc::c_int,
                std::ptr::null_mut::<libc::timespec>(),
            )
        };
        let Ok(count) = usize::try_from(count) else {
            return Err(io::Error::last_os_error());
        };
        for index in 0..count {
            // SAFETY: written above, and by the kernel since.
            let head = unsafe { heads[index].assume_init_ref() };
            let from = from.or_else(|| {
                // SAFETY: asked for one, the kernel has written an address of
                // this length.
                let name = unsafe {
                    SockAddr::new(names[index].assume_init_read(), head.msg_hdr.msg_namelen)
                };
                name.as_socket()
            });
            let Some(from) = from else {
                continue;
            };
            let len = (head.msg_len as usize).min(SLOT);
            let size = put_together(&controls[index]);
            inbox.came.push(Came {
                from,
                at: index * apart(),
                len,
                size: size.unwrap_or(len),
            });
        }
        Ok(count == slots)
    }

    /// The size of the datagrams the kernel put together, if it did: it wrote
    /// nothing over the zeros otherwise.
    fn put_together(control: &[usize; CONTROL.div_ceil(WORD)]) -> Option<usize> {
        let mut bytes = [0; CONTROL];
        for (bytes, word) in bytes.chunks_mut(WORD).zip(control) {
            bytes.copy_from_slice(&word.to_ne_bytes()[..bytes.len()]);
        }
        let int = |at: usize| Some(i32::from_ne_bytes(*bytes[at..].first_chunk()?));
        if int(WORD)? != libc::SOL_UDP || int(WORD + 4)? != UDP_GRO {
            return None;
        }
        // An int, and two bytes in the first kernels that had it.
        let said = usize::from_ne_bytes(*bytes.first_chunk()?);
        let size = if said == HEAD + mem::size_of::<u16>() {
            i32::from(u16::from_ne_bytes(*bytes[HEAD..].first_chunk()?))
        } else {
            int(HEAD)?
        };
        usize::try_from(size).ok().filter(|&size| size != 0)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod system {
    use super::{Came, Inbox};
    use std::{io, net::SocketAddr};
    use tokio::net::UdpSocket;

    /// Room for one datagram; WireGuard's are smaller.
    pub(super) const SLOT: usize = 4096;
    pub(super) const APART: usize = SLOT;

    pub(super) fn prepare(_: &UdpSocket) -> usize {
        1
    }

    /// Never called: no batch here has more than one datagram.
    pub(super) fn send_cut(_: &UdpSocket, _: &[u8], _: usize, _: SocketAddr) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn cuts_no_more(_: &io::Error) -> bool {
        true
    }

    /// Reads into every slot there is. Whether something came to each, so
    /// that there may be more.
    pub(super) fn receive(
        socket: &UdpSocket,
        _: Option<SocketAddr>,
        inbox: &mut Inbox,
    ) -> io::Result<bool> {
        let slots = inbox.slots;
        let memory = Inbox::memory(&mut inbox.memory, slots);
        for (index, slot) in memory.chunks_exact_mut(SLOT).enumerate() {
            match receive_one(socket, slot) {
                Ok((len, from)) => inbox.came.push(Came {
                    from,
                    at: index * SLOT,
                    len,
                    size: len,
                }),
                Err(error) if inbox.came.is_empty() => return Err(error),
                // What came counts. An error that stays is there again.
                Err(_) => return Ok(false),
            }
        }
        Ok(true)
    }

    fn receive_one(socket: &UdpSocket, slot: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let socket = socket2::SockRef::from(socket);
        // SAFETY: bytes that are initialised are fine as such that may not be,
        // and `recv_from` writes nothing but bytes there.
        let slot = unsafe {
            std::slice::from_raw_parts_mut(
                slot.as_mut_ptr().cast::<std::mem::MaybeUninit<u8>>(),
                slot.len(),
            )
        };
        let (len, from) = socket.recv_from(slot)?;
        let from = from.as_socket().ok_or(io::ErrorKind::InvalidData)?;
        Ok((len, from))
    }
}

#[cfg(test)]
mod tests;
