//! A tunnel that is a file descriptor.

use std::io::{self, IoSlice};
use std::ops::Range;
use std::os::fd::{AsRawFd, OwnedFd};
use std::task::{ready, Context, Poll};

use bytes::{BufMut, BytesMut};
use tokio::io::unix::AsyncFd;

use super::{Device, Offload, PARTS};

/// The largest packet there can be.
const LARGEST_PACKET: usize = u16::MAX as usize;
/// The most that stands in front of a packet.
const MOST_FRAMING: usize = 12;

/// What a descriptor has in front of every packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    None,
    /// The family of the packet, as a `utun` of Apple's systems has it.
    Family,
    /// A `virtio_net_hdr` of so many bytes, as Linux has it with
    /// `IFF_VNET_HDR`: it leaves segments of TCP as large as they are, and
    /// takes such segments.
    Virtio(u8),
}

impl Framing {
    fn size(self) -> usize {
        match self {
            Self::None => 0,
            Self::Family => 4,
            Self::Virtio(size) => usize::from(size),
        }
    }
}

/// A tunnel that is a file descriptor.
pub struct Descriptor {
    file: AsyncFd<OwnedFd>,
    framing: Framing,
    mtu: usize,
}

impl Descriptor {
    /// Takes the descriptor, which is made not to block.
    ///
    /// # Errors
    /// When the runtime cannot wait for it.
    pub fn new(file: OwnedFd, framing: Framing, mtu: usize) -> io::Result<Self> {
        // SAFETY: the descriptor is open for as long as `file` lives, and the
        // two calls take and return plain numbers.
        unsafe {
            let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
            if flags < 0
                || libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: the descriptor is the file's own, which stays in the
        // `AsyncFd` until both are dropped.
        let file = unsafe { AsyncFd::register(file)? };
        Ok(Self { file, framing, mtu })
    }

    /// The largest packet of the interface.
    #[must_use]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    fn read(&self, buffer: &mut BytesMut) -> io::Result<usize> {
        let room = buffer.chunk_mut();
        // SAFETY: the kernel writes to `room` and no further, and says how
        // much of it is written, which is all that is taken as such.
        unsafe {
            let read = libc::read(self.file.as_raw_fd(), room.as_mut_ptr().cast(), room.len());
            let read = usize::try_from(read).map_err(|_| io::Error::last_os_error())?;
            buffer.advance_mut(read);
            Ok(read)
        }
    }

    fn framing(&self, headers: &[u8], offload: Option<Offload>) -> [u8; MOST_FRAMING] {
        let mut out = [0; MOST_FRAMING];
        match self.framing {
            Framing::None => {}
            Framing::Family => {
                let family = if headers[0] >> 4 == 4 {
                    libc::AF_INET
                } else {
                    libc::AF_INET6
                };
                out[..4].copy_from_slice(&(family as u32).to_be_bytes());
            }
            // Zeros leave nothing to the system.
            Framing::Virtio(_) => {
                if let Some(offload) = offload {
                    out[0] = 1; // VIRTIO_NET_HDR_F_NEEDS_CSUM
                    if let Some(segment) = offload.segment {
                        out[1] = if offload.v4 { 1 } else { 4 }; // VIRTIO_NET_HDR_GSO_TCPV4, _TCPV6
                        out[4..6].copy_from_slice(&segment.to_ne_bytes());
                    }
                    out[2..4].copy_from_slice(&(headers.len() as u16).to_ne_bytes());
                    out[6..8].copy_from_slice(&(offload.network as u16).to_ne_bytes());
                    out[8..10].copy_from_slice(&16_u16.to_ne_bytes()); // Where TCP has its checksum.
                }
            }
        }
        out
    }
}

impl Device for Descriptor {
    fn segments(&self) -> bool {
        matches!(self.framing, Framing::Virtio(_))
    }

    fn room(&self) -> usize {
        let packet = if self.segments() {
            LARGEST_PACKET
        } else {
            self.mtu
        };
        self.framing.size() + packet
    }

    fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut BytesMut,
    ) -> Poll<io::Result<Range<usize>>> {
        loop {
            let mut ready = ready!(self.file.poll_read_ready(cx))?;
            let start = buffer.len();
            match ready.try_io(|_| self.read(buffer)) {
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                // The other end of a socket that stands for an interface.
                Ok(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                Ok(read) => {
                    let end = start + read?;
                    return Poll::Ready(Ok((start + self.framing.size()).min(end)..end));
                }
                Err(_would_block) => {}
            }
        }
    }

    fn read_now(&self, buffer: &mut BytesMut) -> Option<Range<usize>> {
        let start = buffer.len();
        // What goes wrong is told to whoever waits for a packet.
        let end = start + self.read(buffer).ok().filter(|read| *read > 0)?;
        Some((start + self.framing.size()).min(end)..end)
    }

    fn write(
        &self,
        headers: &[u8],
        payload: &[IoSlice<'_>],
        offload: Option<Offload>,
    ) -> io::Result<()> {
        let framing = self.framing(headers, offload);
        let mut parts = [IoSlice::new(&[]); PARTS + 2];
        parts[0] = IoSlice::new(&framing[..self.framing.size()]);
        parts[1] = IoSlice::new(headers);
        parts[2..2 + payload.len()].copy_from_slice(payload);
        let parts = &parts[usize::from(self.framing.size() == 0)..2 + payload.len()];
        loop {
            // SAFETY: an `IoSlice` is laid out as the kernel's `iovec`, and
            // the slices live until the call returns.
            let written = unsafe {
                libc::writev(
                    self.file.as_raw_fd(),
                    parts.as_ptr().cast(),
                    parts.len() as libc::c_int,
                )
            };
            if written >= 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::ENOBUFS | libc::ENOMEM) => {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                _ => return Err(error),
            }
        }
    }
}
