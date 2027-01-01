//! The owner of a local socket on macOS: the `pcblist_n` tables of
//! `net.inet.tcp` and `net.inet.udp` name, with every socket, the last process
//! that used it, and `proc_pidpath` says what that is.
//!
//! Layouts are Apple's (XNU): `bsd/netinet/in_pcb.h` (`xinpgen`,
//! `xinpcb_n`) and `bsd/sys/socketvar.h` (`xsocket_n`, the `XSO_` kinds).
//! The table is an `xinpgen`, then for each socket a run of records, each
//! beginning with its length and its kind and starting on eight bytes, and an
//! `xinpgen` again. Records are walked by their own length, since their sizes
//! differ between systems; only the fields read need a record long enough.
//! The function over the bytes is plain, so it is tested on any host.
//!
//! No right beyond the user's is asked for.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::Socket;

const XSO_SOCKET: u32 = 0x001;
const XSO_INPCB: u32 = 0x010;
const INP_IPV4: u8 = 0x1;
const INP_IPV6: u8 = 0x2;
/// What of an `xinpcb_n` is read: up to the end of its local address.
const INPCB_READ: usize = 80;
/// What of an `xsocket_n` is read: up to `so_last_pid`.
const SOCKET_READ: usize = 72;

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The two ends of an `xinpcb_n`.
fn ends(record: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let record = record.get(..INPCB_READ)?;
    let port = |at: usize| u16::from_be_bytes([record[at], record[at + 1]]);
    let flags = record[44];
    let address = |at: usize| {
        if flags & INP_IPV6 != 0 {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&record[at..at + 16]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        } else if flags & INP_IPV4 != 0 {
            // An IPv4 address is the last four bytes of its sixteen.
            let v4 = &record[at + 12..at + 16];
            Some(IpAddr::V4(Ipv4Addr::new(v4[0], v4[1], v4[2], v4[3])))
        } else {
            None
        }
    };
    Some((
        SocketAddr::new(address(64)?, port(18)),
        SocketAddr::new(address(48)?, port(16)),
    ))
}

/// The sockets of a `pcblist_n` table with the pid that used each last. A
/// table that lies about a length is read as far as it makes sense.
#[must_use]
pub fn parse_pcblist(buffer: &[u8]) -> Vec<Socket> {
    let mut sockets = Vec::new();
    let round = |length: usize| length.saturating_add(7) & !7;
    let mut at = word(buffer, 0).map_or(buffer.len(), |length| round(length as usize));
    let mut pending = None;
    while let (Some(length), Some(kind)) = (word(buffer, at), word(buffer, at.saturating_add(4))) {
        let length = length as usize;
        if length < 8 {
            break;
        }
        let Some(record) = at.checked_add(length).and_then(|end| buffer.get(at..end)) else {
            break;
        };
        // The closing `xinpgen` has a count where a record has its kind, and
        // is shorter than anything read here.
        match kind {
            XSO_INPCB => pending = ends(record),
            XSO_SOCKET if length >= SOCKET_READ => {
                let pid = word(record, 68).unwrap_or(0);
                if let Some((local, remote)) = pending.take() {
                    if pid != 0 {
                        sockets.push(Socket {
                            local,
                            remote,
                            owner: pid,
                        });
                    }
                }
            }
            _ => {}
        }
        at = at.saturating_add(round(length));
    }
    sockets
}

#[cfg(target_os = "macos")]
pub use system::find_owner;

#[cfg(target_os = "macos")]
mod system {
    use std::ffi::CStr;
    use std::io;
    use std::net::SocketAddr;

    use super::super::{choose, OwnerImage, Socket};
    use super::parse_pcblist;

    fn table(name: &CStr) -> io::Result<Vec<u8>> {
        // The table grows between the two calls now and then: ask again.
        for _ in 0..8 {
            let mut size = 0_usize;
            // SAFETY: a size query: no buffer, and `size` is written.
            let status = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if status != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buffer = vec![0_u8; size + size / 8 + 4096];
            let mut size = buffer.len();
            // SAFETY: `buffer` holds `size` bytes and lives through the call.
            let status = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    &mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if status == 0 {
                buffer.truncate(size);
                return Ok(buffer);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOMEM) {
                return Err(error);
            }
        }
        Err(io::Error::other("the socket table kept growing"))
    }

    fn image_path(pid: u32) -> Option<String> {
        let mut buffer = vec![0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buffer` holds the length that is told.
        let length = unsafe {
            libc::proc_pidpath(
                libc::c_int::try_from(pid).ok()?,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
            )
        };
        let length = usize::try_from(length).ok().filter(|&length| length > 0)?;
        Some(String::from_utf8_lossy(buffer.get(..length)?).into_owned())
    }

    /// The program that owns the socket whose local side is `local`, and
    /// whose far side is `far` where that is known. `Ok(None)` when no socket
    /// is there or its process cannot be asked about.
    ///
    /// # Errors
    /// The system refused to give the table.
    pub fn find_owner(
        udp: bool,
        local: SocketAddr,
        far: Option<SocketAddr>,
    ) -> io::Result<Option<OwnerImage>> {
        let name = if udp {
            c"net.inet.udp.pcblist_n"
        } else {
            c"net.inet.tcp.pcblist_n"
        };
        let mut sockets: Vec<Socket> = parse_pcblist(&table(name)?);
        // A listener has no far end and sends nothing of its own.
        if !udp {
            sockets.retain(|socket| socket.remote.port() != 0);
        }
        Ok(choose(&sockets, local, far)
            .and_then(|pid| image_path(pid).map(|path| OwnerImage { pid, path })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn record(kind: u32, length: usize) -> Vec<u8> {
        let mut bytes = vec![0_u8; length];
        bytes[..4].copy_from_slice(&(length as u32).to_ne_bytes());
        bytes[4..8].copy_from_slice(&kind.to_ne_bytes());
        bytes
    }

    fn pad(table: &mut Vec<u8>, record: &[u8]) {
        table.extend_from_slice(record);
        table.resize((table.len() + 7) & !7, 0);
    }

    fn inpcb(flags: u8, local: SocketAddr, remote: SocketAddr, length: usize) -> Vec<u8> {
        let mut bytes = record(XSO_INPCB, length);
        bytes[16..18].copy_from_slice(&remote.port().to_be_bytes());
        bytes[18..20].copy_from_slice(&local.port().to_be_bytes());
        bytes[44] = flags;
        for (at, address) in [(48, remote.ip()), (64, local.ip())] {
            match address {
                IpAddr::V4(ip) => bytes[at + 12..at + 16].copy_from_slice(&ip.octets()),
                IpAddr::V6(ip) => bytes[at..at + 16].copy_from_slice(&ip.octets()),
            }
        }
        bytes
    }

    fn socket(pid: u32, length: usize) -> Vec<u8> {
        let mut bytes = record(XSO_SOCKET, length);
        bytes[68..72].copy_from_slice(&pid.to_ne_bytes());
        bytes
    }

    fn table(sockets: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut table = record(1, 24);
        for (inpcb, socket) in sockets {
            pad(&mut table, inpcb);
            pad(&mut table, socket);
            // Buffers, statistics and a TCP block follow, of sizes of their own.
            pad(&mut table, &record(0x002, 36));
            pad(&mut table, &record(0x020, 204));
        }
        pad(&mut table, &record(sockets.len() as u32, 24));
        table
    }

    #[test]
    fn each_socket_is_read_from_its_own_records_whatever_their_sizes() {
        let v4 = (
            inpcb(INP_IPV4, at("10.0.0.2:5000"), at("203.0.113.7:443"), 104),
            socket(41, 100),
        );
        // A newer system's longer records, and a dual-stack wildcard socket.
        let v6 = (
            inpcb(INP_IPV4 | INP_IPV6, at("[::]:5001"), at("[::]:0"), 128),
            socket(42, 120),
        );
        let sockets = parse_pcblist(&table(&[v4, v6]));
        assert_eq!(sockets.len(), 2);
        assert_eq!(sockets[0].local, at("10.0.0.2:5000"));
        assert_eq!(sockets[0].remote, at("203.0.113.7:443"));
        assert_eq!(sockets[0].owner, 41);
        assert_eq!(sockets[1].local, at("[::]:5001"));
        assert_eq!(sockets[1].owner, 42);
    }

    #[test]
    fn hostile_lengths_are_read_as_far_as_they_make_sense() {
        let one = (
            inpcb(INP_IPV4, at("10.0.0.2:5000"), at("10.0.0.3:1"), 104),
            socket(9, 100),
        );
        let whole = table(&[one]);
        for cut in 0..whole.len() {
            let _ = parse_pcblist(&whole[..cut]);
        }
        for length in [0_u32, 7, 8, u32::MAX] {
            let mut bytes = whole.clone();
            bytes[24..28].copy_from_slice(&length.to_ne_bytes());
            let _ = parse_pcblist(&bytes);
            let mut bytes = whole.clone();
            bytes[..4].copy_from_slice(&length.to_ne_bytes());
            let _ = parse_pcblist(&bytes);
        }
        // Records too short for the fields read name nobody.
        let short = (record(XSO_INPCB, 40), socket(9, 100));
        assert!(parse_pcblist(&table(&[short])).is_empty());
    }
}
