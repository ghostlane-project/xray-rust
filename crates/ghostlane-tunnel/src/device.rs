//! What a tunnel's packets are read from and written to.

use std::io::{self, IoSlice};
use std::ops::Range;
use std::task::{Context, Poll};

use bytes::BytesMut;

#[cfg(unix)]
mod descriptor;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(feature = "memory")]
pub mod memory;
#[cfg(windows)]
mod wintun;
#[cfg(unix)]
pub use descriptor::{Descriptor, Framing};
#[cfg(target_os = "linux")]
pub use linux::index;
#[cfg(windows)]
pub use wintun::{Adapter, Wintun};

/// The interface of a tunnel.
pub trait Device: Send + Sync + 'static {
    /// Whether it gives segments of TCP that are larger than its MTU, and
    /// takes such segments and splits them by itself.
    fn segments(&self) -> bool {
        false
    }

    /// How much room a read has to have: the largest packet, and what the
    /// device puts in front of it.
    fn room(&self) -> usize;

    /// Reads a packet to the end of `buffer`, which has [`Device::room`], and
    /// answers where in `buffer` it lies.
    fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut BytesMut,
    ) -> Poll<io::Result<Range<usize>>>;

    /// Reads a packet that is there already, as [`Device::poll_read`] does.
    /// Nobody is told when one comes later.
    fn read_now(&self, buffer: &mut BytesMut) -> Option<Range<usize>>;

    /// Writes the packet that is `headers` and `payload`, of at most
    /// [`PARTS`] slices.
    ///
    /// # Errors
    /// `WouldBlock` when there is no room for it now.
    fn write(
        &self,
        headers: &[u8],
        payload: &[IoSlice<'_>],
        offload: Option<Offload>,
    ) -> io::Result<()>;
}

/// Of how many slices the payload of a packet is at most.
pub const PARTS: usize = 7;

/// What of a segment of TCP is left to a device that takes large ones.
#[derive(Debug, Clone, Copy)]
pub struct Offload {
    /// How long the header of the network layer is: the segment starts there,
    /// and its checksum field holds the sum of the pseudo header.
    pub network: usize,
    pub v4: bool,
    /// Into payloads of which size the segment is to be split, if at all.
    pub segment: Option<u16>,
}
