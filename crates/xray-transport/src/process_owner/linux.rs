//! The owner of a local socket on Linux: `NETLINK_SOCK_DIAG` names the
//! socket's inode and uid, and `/proc/<pid>/fd` says which process holds it.
//!
//! Layouts are the kernel's: `linux/netlink.h` (`nlmsghdr`, `nlmsgerr`),
//! `linux/sock_diag.h` (`SOCK_DIAG_BY_FAMILY`) and `linux/inet_diag.h`
//! (`inet_diag_req_v2`, `inet_diag_msg`, `inet_diag_sockid`). The functions
//! over bytes are plain, so they are tested on any host.
//!
//! No right beyond the user's is asked for: the descriptors of another user's
//! process cannot be read, and then nothing is found.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::Socket;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
/// `NLM_F_ROOT | NLM_F_MATCH`.
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_HEADER: usize = 16;
/// `inet_diag_msg`: four bytes, the sockid, five words.
const MESSAGE: usize = 72;
/// `AF_INET` and `AF_INET6` of Linux.
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
const TCP_LISTEN: u8 = 10;

/// A socket a dump or an exact query answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagSocket {
    pub socket: Socket,
    pub uid: u32,
}

/// What one read of the netlink socket held.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    pub sockets: Vec<DiagSocket>,
    /// A dump is over, or the kernel refused.
    pub done: bool,
}

/// An `inet_diag_req_v2` in its netlink message. With `far` and no dump it
/// asks for the one socket between `local` and `far`; a dump names the local
/// port only, and the kernel leaves the other sockets out.
#[must_use]
pub fn request(
    family: u8,
    protocol: u8,
    dump: bool,
    local: SocketAddr,
    far: Option<SocketAddr>,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(NLMSG_HEADER + 56);
    message.extend(((NLMSG_HEADER + 56) as u32).to_ne_bytes());
    message.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    let flags = if dump {
        NLM_F_REQUEST | NLM_F_DUMP
    } else {
        NLM_F_REQUEST
    };
    message.extend(flags.to_ne_bytes());
    message.extend([0; 8]); // sequence, port
    message.extend([family, protocol, 0, 0]);
    message.extend(u32::MAX.to_ne_bytes()); // every state
    message.extend(local.port().to_be_bytes());
    let far = far.filter(|_| !dump);
    message.extend(far.map_or(0, |far| far.port()).to_be_bytes());
    let address = |address: Option<SocketAddr>| {
        let mut bytes = [0_u8; 16];
        match address.filter(|_| !dump).map(|address| address.ip()) {
            Some(IpAddr::V4(ip)) if family == AF_INET => bytes[..4].copy_from_slice(&ip.octets()),
            Some(IpAddr::V4(ip)) => bytes = ip.to_ipv6_mapped().octets(),
            Some(IpAddr::V6(ip)) => bytes = ip.octets(),
            None => {}
        }
        bytes
    };
    message.extend(address(Some(local)));
    message.extend(address(far));
    message.extend(0_u32.to_ne_bytes()); // interface
    message.extend([0xff; 8]); // no cookie
    message
}

/// The messages of one read. A message that says it is longer than what is
/// left ends the reading.
#[must_use]
pub fn parse_answer(mut buffer: &[u8]) -> Answer {
    let mut answer = Answer::default();
    while let Some(header) = buffer.get(..NLMSG_HEADER) {
        let length = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        let Some(body) = buffer.get(NLMSG_HEADER..length) else {
            answer.done = true;
            break;
        };
        match kind {
            NLMSG_DONE | NLMSG_ERROR => {
                answer.done = true;
                break;
            }
            SOCK_DIAG_BY_FAMILY => answer.sockets.extend(parse_message(body)),
            _ => {}
        }
        // Messages start on four bytes.
        let next = length.saturating_add(3) & !3;
        buffer = buffer.get(next..).unwrap_or_default();
    }
    answer
}

fn parse_message(body: &[u8]) -> Option<DiagSocket> {
    let body = body.get(..MESSAGE)?;
    let word = |at: usize| u32::from_ne_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
    let (family, state) = (body[0], body[1]);
    let port = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]);
    let address = |at: usize| match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(
            body[at],
            body[at + 1],
            body[at + 2],
            body[at + 3],
        ))),
        AF_INET6 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&body[at..at + 16]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    };
    let inode = word(68);
    // A socket that is closing (TIME_WAIT) is nobody's any more, and a
    // listener sends nothing of its own.
    if inode == 0 || state == TCP_LISTEN {
        return None;
    }
    Some(DiagSocket {
        socket: Socket {
            local: SocketAddr::new(address(8)?, port(4)),
            remote: SocketAddr::new(address(24)?, port(6)),
            owner: inode,
        },
        uid: word(64),
    })
}

#[cfg(target_os = "linux")]
pub use system::find_owner;

#[cfg(target_os = "linux")]
mod system {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::io;
    use std::net::SocketAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::sync::Mutex;

    use super::super::{choose, OwnerImage, Socket};
    use super::{parse_answer, request, DiagSocket, AF_INET, AF_INET6};

    /// `NETLINK_SOCK_DIAG`.
    const SOCK_DIAG: libc::c_int = 4;

    fn netlink() -> io::Result<OwnedFd> {
        // SAFETY: a plain socket call; the descriptor is owned below.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                SOCK_DIAG,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a descriptor nothing else holds.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // A kernel that does not answer must not hold the flow for ever.
        let limit = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        // SAFETY: the option's value is a `timeval` that lives through the call.
        let set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const limit).cast(),
                std::mem::size_of_val(&limit) as libc::socklen_t,
            )
        };
        if set < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }

    fn ask(message: &[u8], dump: bool) -> io::Result<Vec<DiagSocket>> {
        let socket = netlink()?;
        // SAFETY: `message` is read for its length; an unconnected netlink
        // socket sends to the kernel.
        let sent = unsafe {
            libc::send(
                socket.as_raw_fd(),
                message.as_ptr().cast(),
                message.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut found = Vec::new();
        let mut buffer = vec![0_u8; 32 * 1024];
        loop {
            // SAFETY: `buffer` is written within its length.
            let read = unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            let Ok(read) = usize::try_from(read) else {
                return Err(io::Error::last_os_error());
            };
            let answer = parse_answer(&buffer[..read]);
            found.extend(answer.sockets);
            // An exact query is answered with one message and no end.
            if answer.done || read == 0 || !dump {
                return Ok(found);
            }
        }
    }

    /// The inode and uid of the socket at `local`.
    fn socket_at(
        udp: bool,
        local: SocketAddr,
        far: Option<SocketAddr>,
    ) -> io::Result<Option<(u32, u32)>> {
        let protocol = if udp {
            libc::IPPROTO_UDP
        } else {
            libc::IPPROTO_TCP
        } as u8;
        let family = if local.is_ipv4() { AF_INET } else { AF_INET6 };
        // One TCP connection is looked up directly.
        if let (false, Some(far)) = (udp, far) {
            let one = ask(&request(family, protocol, false, local, Some(far)), false)?;
            if let Some(found) = one.iter().find(|found| {
                found.socket.remote.port() == far.port()
                    && found.socket.remote.ip().to_canonical() == far.ip().to_canonical()
            }) {
                return Ok(Some((found.socket.owner, found.uid)));
            }
        }
        // An IPv4 flow may be a socket of the IPv6 family's.
        let families: &[u8] = if local.is_ipv4() {
            &[AF_INET, AF_INET6]
        } else {
            &[AF_INET6]
        };
        let mut found = Vec::new();
        for &family in families {
            found.extend(ask(&request(family, protocol, true, local, None), true)?);
        }
        let sockets: Vec<Socket> = found.iter().map(|found| found.socket).collect();
        Ok(choose(&sockets, local, far).and_then(|inode| {
            let uid = found.iter().find(|found| found.socket.owner == inode)?.uid;
            Some((inode, uid))
        }))
    }

    /// Whether `pid` holds the socket named `link`. A process of another user
    /// shows nothing.
    fn holds(pid: u32, link: &OsStr) -> bool {
        let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            return false;
        };
        entries.flatten().any(|entry| {
            std::fs::read_link(entry.path()).is_ok_and(|target| target.as_os_str() == link)
        })
    }

    /// The process found last for a uid, tried first: a program that opened
    /// one connection opens the next.
    static LAST: Mutex<Option<HashMap<u32, u32>>> = Mutex::new(None);
    /// Uids remembered at once.
    const REMEMBERED: usize = 64;

    fn holder(inode: u32, uid: u32) -> Option<u32> {
        let link = format!("socket:[{inode}]");
        let link = OsStr::new(&link);
        let last = LAST
            .lock()
            .ok()
            .and_then(|last| last.as_ref()?.get(&uid).copied());
        if let Some(pid) = last.filter(|&pid| holds(pid, link)) {
            return Some(pid);
        }
        let mut pids: Vec<u32> = std::fs::read_dir("/proc")
            .ok()?
            .flatten()
            .filter_map(|entry| {
                std::str::from_utf8(entry.file_name().as_bytes())
                    .ok()?
                    .parse()
                    .ok()
            })
            .collect();
        // The newest first: a new connection is most often a new program's.
        pids.sort_unstable_by(|a, b| b.cmp(a));
        let found = pids
            .into_iter()
            .find(|&pid| Some(pid) != last && holds(pid, link))?;
        if let Ok(mut last) = LAST.lock() {
            let last = last.get_or_insert_with(HashMap::new);
            if last.len() >= REMEMBERED {
                last.clear();
            }
            last.insert(uid, found);
        }
        Some(found)
    }

    fn image_path(pid: u32) -> Option<String> {
        let path: PathBuf = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let path = path.to_string_lossy();
        // The kernel adds this once the file was replaced, by an update say:
        // it is no part of the program's path.
        Some(path.strip_suffix(" (deleted)").unwrap_or(&path).to_owned())
    }

    /// The program that owns the socket whose local side is `local`, and
    /// whose far side is `far` where that is known. `Ok(None)` when no socket
    /// is there, or its process is not ours to read.
    ///
    /// # Errors
    /// The system refused the netlink socket or its query.
    pub fn find_owner(
        udp: bool,
        local: SocketAddr,
        far: Option<SocketAddr>,
    ) -> io::Result<Option<OwnerImage>> {
        let Some((inode, uid)) = socket_at(udp, local, far)? else {
            return Ok(None);
        };
        // SAFETY: a plain query.
        let own = unsafe { libc::geteuid() };
        // Only root reads another user's processes: do not walk them in vain.
        if own != 0 && own != uid {
            return Ok(None);
        }
        Ok(holder(inode, uid).and_then(|pid| image_path(pid).map(|path| OwnerImage { pid, path })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// An `inet_diag_msg` in its netlink message.
    fn message(
        family: u8,
        state: u8,
        local: SocketAddr,
        remote: SocketAddr,
        uid: u32,
        inode: u32,
    ) -> Vec<u8> {
        let mut bytes = ((NLMSG_HEADER + MESSAGE) as u32).to_ne_bytes().to_vec();
        bytes.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        bytes.extend([0; 10]);
        bytes.extend([family, state, 0, 0]);
        bytes.extend(local.port().to_be_bytes());
        bytes.extend(remote.port().to_be_bytes());
        for address in [local.ip(), remote.ip()] {
            let mut field = [0_u8; 16];
            match address {
                IpAddr::V4(ip) => field[..4].copy_from_slice(&ip.octets()),
                IpAddr::V6(ip) => field = ip.octets(),
            }
            bytes.extend(field);
        }
        bytes.extend([0; 12]); // interface, cookie
        bytes.extend([0; 12]); // expires, queues
        bytes.extend(uid.to_ne_bytes());
        bytes.extend(inode.to_ne_bytes());
        bytes
    }

    fn end() -> Vec<u8> {
        let mut bytes = 20_u32.to_ne_bytes().to_vec();
        bytes.extend(NLMSG_DONE.to_ne_bytes());
        bytes.extend([0; 14]);
        bytes
    }

    #[test]
    fn a_dump_is_read_by_its_offsets_and_ends_where_the_kernel_says() {
        let mut dump = message(
            AF_INET,
            1,
            at("10.0.0.2:5000"),
            at("203.0.113.7:443"),
            1000,
            77,
        );
        dump.extend(message(AF_INET6, 7, at("[::]:5000"), at("[::]:0"), 0, 78));
        dump.extend(end());
        let answer = parse_answer(&dump);
        assert!(answer.done);
        assert_eq!(answer.sockets.len(), 2);
        let first = answer.sockets[0];
        assert_eq!(first.socket.local, at("10.0.0.2:5000"));
        assert_eq!(first.socket.remote, at("203.0.113.7:443"));
        assert_eq!((first.socket.owner, first.uid), (77, 1000));
        assert_eq!(answer.sockets[1].socket.local, at("[::]:5000"));
    }

    #[test]
    fn listeners_and_closing_sockets_are_nobodys() {
        let mut dump = message(AF_INET, TCP_LISTEN, at("0.0.0.0:80"), at("0.0.0.0:0"), 0, 5);
        dump.extend(message(
            AF_INET,
            6,
            at("10.0.0.2:80"),
            at("10.0.0.3:1"),
            0,
            0,
        ));
        assert!(parse_answer(&dump).sockets.is_empty());
    }

    #[test]
    fn hostile_lengths_end_the_reading() {
        let whole = message(AF_INET, 1, at("10.0.0.2:5000"), at("10.0.0.3:1"), 1, 2);
        for cut in 0..whole.len() {
            assert!(parse_answer(&whole[..cut]).sockets.is_empty(), "{cut}");
        }
        for length in [0_u32, 3, 15, 17, u32::MAX] {
            let mut bytes = whole.clone();
            bytes[..4].copy_from_slice(&length.to_ne_bytes());
            let answer = parse_answer(&bytes);
            assert!(answer.sockets.is_empty(), "{length}");
        }
        // A message of the kind asked for that is too short holds no socket.
        let mut short = 20_u32.to_ne_bytes().to_vec();
        short.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        short.extend([0; 14]);
        assert!(parse_answer(&short).sockets.is_empty());
    }

    #[test]
    fn a_request_names_the_socket_or_the_port() {
        let (local, far) = (at("10.0.0.2:5000"), at("203.0.113.7:443"));
        let exact = request(AF_INET, 6, false, local, Some(far));
        assert_eq!(exact.len(), NLMSG_HEADER + 56);
        assert_eq!(exact[16..20], [AF_INET, 6, 0, 0]);
        assert_eq!(exact[24..28], [0x13, 0x88, 0x01, 0xbb]);
        assert_eq!(exact[28..32], [10, 0, 0, 2]);
        assert_eq!(exact[44..48], [203, 0, 113, 7]);
        let dump = request(AF_INET6, 17, true, local, Some(far));
        assert_eq!(dump[24..28], [0x13, 0x88, 0, 0]);
        assert!(dump[28..60].iter().all(|&byte| byte == 0));
    }
}
