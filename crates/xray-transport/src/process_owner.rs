//! Which program owns a local socket, as each system tells it: Windows' own
//! TCP and UDP tables (`GetExtendedTcpTable` / `GetExtendedUdpTable` with the
//! owner's pid, both address families) and the owner's image path
//! (`QueryFullProcessImageNameW`); on Linux [`linux`] and on macOS
//! [`macos`].
//!
//! What a system returns is read by plain functions over its bytes, so each
//! layout is tested on any host; only the system calls are behind a `cfg`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

pub mod linux;
pub mod macos;

/// A socket as a system lists it: both its ends (a port of 0 is no far end)
/// and whoever owns it, an inode on Linux and a pid on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socket {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub owner: u32,
}

/// The one owner of the socket a flow from `local` to `far` came out of.
/// Sockets connected to another far end cannot have sent it, and those
/// connected to `far` decide before the others. Then the address decides, as
/// in [`pick_row`] and [`pick_dual_stack`].
#[must_use]
pub fn choose(sockets: &[Socket], local: SocketAddr, far: Option<SocketAddr>) -> Option<u32> {
    let is_far = |remote: SocketAddr| {
        far.is_some_and(|far| {
            remote.port() == far.port() && remote.ip().to_canonical() == far.ip().to_canonical()
        })
    };
    let able = sockets.iter().filter(|socket| {
        socket.local.port() == local.port()
            && (far.is_none() || socket.remote.port() == 0 || is_far(socket.remote))
    });
    let connected = able.clone().any(|socket| is_far(socket.remote));
    let (v4, v6): (Vec<OwnerRow>, Vec<OwnerRow>) = able
        .filter(|socket| !connected || is_far(socket.remote))
        .map(|socket| OwnerRow {
            addr: socket.local.ip(),
            port: socket.local.port(),
            pid: socket.owner,
        })
        .partition(|row| row.addr.is_ipv4());
    let pick = match local {
        SocketAddr::V4(flow) => match pick_row(&v4, local) {
            Pick::Miss => pick_dual_stack(&v6, flow),
            pick => pick,
        },
        SocketAddr::V6(_) => pick_row(&v6, local),
    };
    match pick {
        Pick::One(owner) => Some(owner),
        Pick::Miss | Pick::Ambiguous => None,
    }
}

/// One socket of a table: its local side and the pid that owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerRow {
    pub addr: IpAddr,
    pub port: u16,
    pub pid: u32,
}

/// Which table a buffer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}

impl Table {
    /// (bytes per row, offset of the local address, of the local port, of the pid)
    const fn layout(self) -> (usize, usize, usize, usize) {
        match self {
            // MIB_TCPROW_OWNER_PID: state, local addr, local port, remote addr, remote port, pid.
            Self::Tcp4 => (24, 4, 8, 20),
            // MIB_TCP6ROW_OWNER_PID: local addr[16], scope, port, remote addr[16], scope, port, state, pid.
            Self::Tcp6 => (56, 0, 20, 52),
            // MIB_UDPROW_OWNER_PID: local addr, local port, pid.
            Self::Udp4 => (12, 0, 4, 8),
            // MIB_UDP6ROW_OWNER_PID: local addr[16], scope, port, pid.
            Self::Udp6 => (28, 0, 20, 24),
        }
    }

    const fn v6(self) -> bool {
        matches!(self, Self::Tcp6 | Self::Udp6)
    }
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The rows of a table buffer: a `u32` count, then that many rows. A buffer
/// shorter than its count says is read as far as it goes. A port is kept in
/// the low 16 bits of its word, in network order.
pub fn parse_table(table: Table, buffer: &[u8]) -> Vec<OwnerRow> {
    let (size, addr_at, port_at, pid_at) = table.layout();
    let count = word(buffer, 0).unwrap_or(0) as usize;
    let mut rows = Vec::new();
    for index in 0..count {
        let start = 4 + index * size;
        let Some(row) = buffer.get(start..start + size) else {
            break;
        };
        let addr = if table.v6() {
            let Some(bytes) = row.get(addr_at..addr_at + 16) else {
                break;
            };
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(bytes);
            IpAddr::V6(Ipv6Addr::from(octets))
        } else {
            let Some(bytes) = row.get(addr_at..addr_at + 4) else {
                break;
            };
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        };
        let (Some(port), Some(pid)) = (word(row, port_at), word(row, pid_at)) else {
            break;
        };
        rows.push(OwnerRow {
            addr,
            // The port sits in the first two bytes of its word, big-endian.
            port: u16::from_be_bytes([port.to_ne_bytes()[0], port.to_ne_bytes()[1]]),
            pid,
        });
    }
    rows
}

/// What a table says about one local port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// No row of that port at any address asked about.
    Miss,
    /// One process owns it.
    One(u32),
    /// Several processes hold the port at the address that matched (two
    /// sockets sharing a port with `SO_REUSEADDR`): whose flow it is cannot
    /// be told, and none is guessed.
    Ambiguous,
}

/// The first of `tiers` (an address each) that any row of `port` is bound to
/// decides: one distinct pid is [`Pick::One`], more is [`Pick::Ambiguous`].
/// A later tier is never asked once an earlier one has rows.
pub fn pick_tiers(rows: &[OwnerRow], port: u16, tiers: &[IpAddr]) -> Pick {
    for tier in tiers {
        let mut pids: Vec<u32> = rows
            .iter()
            .filter(|row| row.port == port && row.addr == *tier)
            .map(|row| row.pid)
            .collect();
        pids.sort_unstable();
        pids.dedup();
        match pids.as_slice() {
            [] => {}
            [pid] => return Pick::One(*pid),
            _ => return Pick::Ambiguous,
        }
    }
    Pick::Miss
}

fn unspecified(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

/// The socket at `local` in a table of its own family: the rows bound to that
/// address, else those bound to the unspecified address of its family (a UDP
/// socket usually is).
pub fn pick_row(rows: &[OwnerRow], local: SocketAddr) -> Pick {
    pick_tiers(rows, local.port(), &[local.ip(), unspecified(local.ip())])
}

/// An IPv4 flow in the IPv6 table: a socket of the other family with
/// `IPV6_V6ONLY` off (the JVM's default, .NET's `DualMode`) sends IPv4 and is
/// listed there, as `::ffff:<ip>` or as `::`.
pub fn pick_dual_stack(rows: &[OwnerRow], local: SocketAddrV4) -> Pick {
    pick_tiers(
        rows,
        local.port(),
        &[
            IpAddr::V6(local.ip().to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ],
    )
}

/// The pid owning the socket at `local`, or `None` when none does or several
/// do.
pub fn pick_owner(rows: &[OwnerRow], local: SocketAddr) -> Option<u32> {
    match pick_row(rows, local) {
        Pick::One(pid) => Some(pid),
        Pick::Miss | Pick::Ambiguous => None,
    }
}

/// The executable of the process `pid`, and `pid` itself.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerImage {
    pub pid: u32,
    pub path: String,
}

#[cfg(target_os = "linux")]
pub use linux::find_owner;
#[cfg(target_os = "macos")]
pub use macos::find_owner;
#[cfg(windows)]
pub use system::find_owner;

#[cfg(windows)]
mod system {
    use super::{parse_table, pick_dual_stack, pick_row, OwnerImage, Pick, Table};
    use std::io;
    use std::net::SocketAddr;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
    const UDP_TABLE_OWNER_PID: i32 = 1;
    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut u8,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            table: *mut u8,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn QueryFullProcessImageNameW(
            process: *mut core::ffi::c_void,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    fn read_table(udp: bool, family: u32) -> io::Result<Vec<u8>> {
        // The table grows between the two calls now and then: ask again, a few times.
        let mut size = 0_u32;
        let mut buffer: Vec<u8> = Vec::new();
        for _ in 0..8 {
            let pointer = if buffer.is_empty() {
                std::ptr::null_mut()
            } else {
                buffer.as_mut_ptr()
            };
            // SAFETY: `pointer` is null with a zero `size`, or the start of
            // `buffer`, which holds at least `size` bytes; both live through the call.
            let status = unsafe {
                if udp {
                    GetExtendedUdpTable(pointer, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
                } else {
                    GetExtendedTcpTable(pointer, &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
                }
            };
            match status {
                NO_ERROR => {
                    buffer.truncate(size as usize);
                    return Ok(buffer);
                }
                ERROR_INSUFFICIENT_BUFFER => buffer = vec![0; size as usize + 4096],
                other => {
                    return Err(io::Error::from_raw_os_error(
                        i32::try_from(other).unwrap_or(i32::MAX),
                    ))
                }
            }
        }
        Err(io::Error::other("the owner table kept growing"))
    }

    fn image_path(pid: u32) -> Option<String> {
        // SAFETY: a plain query; the handle is closed below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buffer = vec![0_u16; 32_768];
        let mut size = u32::try_from(buffer.len()).unwrap_or(32_768);
        // SAFETY: `buffer` holds `size` UTF-16 units and outlives the call.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
        // SAFETY: `handle` came from `OpenProcess` and is closed once.
        unsafe { CloseHandle(handle) };
        (ok != 0).then(|| String::from_utf16_lossy(&buffer[..size as usize]))
    }

    /// The program that owns the socket whose local side is `local`, in the
    /// TCP table or the UDP one. `Ok(None)` when no socket is there or its
    /// process cannot be opened (the system's own).
    ///
    /// # Errors
    /// The system refused to give the table.
    pub fn find_owner(
        udp: bool,
        local: SocketAddr,
        _far: Option<SocketAddr>,
    ) -> io::Result<Option<OwnerImage>> {
        let (family, table) = match (local.is_ipv4(), udp) {
            (true, false) => (AF_INET, Table::Tcp4),
            (false, false) => (AF_INET6, Table::Tcp6),
            (true, true) => (AF_INET, Table::Udp4),
            (false, true) => (AF_INET6, Table::Udp6),
        };
        let rows = parse_table(table, &read_table(udp, family)?);
        let mut pick = pick_row(&rows, local);
        if let (Pick::Miss, SocketAddr::V4(v4)) = (pick, local) {
            let (family, table) = if udp {
                (AF_INET6, Table::Udp6)
            } else {
                (AF_INET6, Table::Tcp6)
            };
            let rows6 = parse_table(table, &read_table(udp, family)?);
            pick = pick_dual_stack(&rows6, v4);
        }
        Ok(match pick {
            Pick::One(pid) => image_path(pid).map(|path| OwnerImage { pid, path }),
            Pick::Miss | Pick::Ambiguous => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word_bytes(value: u32) -> [u8; 4] {
        value.to_ne_bytes()
    }

    /// A port as the system keeps it: network order in the first two bytes.
    fn port_word(port: u16) -> [u8; 4] {
        let [high, low] = port.to_be_bytes();
        [high, low, 0, 0]
    }

    fn tcp4_buffer(rows: &[([u8; 4], u16, u32)]) -> Vec<u8> {
        let mut buffer = word_bytes(u32::try_from(rows.len()).unwrap()).to_vec();
        for (addr, port, pid) in rows {
            buffer.extend(word_bytes(5)); // state
            buffer.extend(addr);
            buffer.extend(port_word(*port));
            buffer.extend([0; 8]); // remote addr, remote port
            buffer.extend(word_bytes(*pid));
        }
        buffer
    }

    #[test]
    fn tcp4_rows_are_read_by_their_offsets() {
        let buffer = tcp4_buffer(&[([10, 0, 0, 2], 51000, 4242), ([10, 0, 0, 2], 443, 7)]);
        let rows = parse_table(Table::Tcp4, &buffer);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].addr, "10.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!((rows[0].port, rows[0].pid), (51000, 4242));
        assert_eq!((rows[1].port, rows[1].pid), (443, 7));
    }

    #[test]
    fn tcp6_udp4_udp6_rows_are_read_by_their_offsets() {
        let v6: Ipv6Addr = "fd00::2".parse().unwrap();
        let mut tcp6 = word_bytes(1).to_vec();
        tcp6.extend(v6.octets());
        tcp6.extend([0; 4]); // scope
        tcp6.extend(port_word(5353));
        tcp6.extend([0; 16 + 4 + 4 + 4]); // remote, scope, port, state
        tcp6.extend(word_bytes(99));
        let rows = parse_table(Table::Tcp6, &tcp6);
        assert_eq!(
            rows,
            [OwnerRow {
                addr: IpAddr::V6(v6),
                port: 5353,
                pid: 99
            }]
        );

        let mut udp4 = word_bytes(1).to_vec();
        udp4.extend([0, 0, 0, 0]);
        udp4.extend(port_word(40000));
        udp4.extend(word_bytes(31));
        let rows = parse_table(Table::Udp4, &udp4);
        assert_eq!(
            rows,
            [OwnerRow {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 40000,
                pid: 31
            }]
        );

        let mut udp6 = word_bytes(1).to_vec();
        udp6.extend(v6.octets());
        udp6.extend([0; 4]);
        udp6.extend(port_word(40001));
        udp6.extend(word_bytes(32));
        let rows = parse_table(Table::Udp6, &udp6);
        assert_eq!(
            rows,
            [OwnerRow {
                addr: IpAddr::V6(v6),
                port: 40001,
                pid: 32
            }]
        );
    }

    #[test]
    fn a_short_buffer_is_read_as_far_as_it_goes() {
        let mut buffer = tcp4_buffer(&[([10, 0, 0, 2], 1, 2), ([10, 0, 0, 2], 3, 4)]);
        buffer.truncate(buffer.len() - 5);
        assert_eq!(parse_table(Table::Tcp4, &buffer).len(), 1);
        assert!(parse_table(Table::Tcp4, &[]).is_empty());
    }

    #[test]
    fn the_owner_is_the_row_of_that_port_and_address() {
        let row = |addr: &str, port, pid| OwnerRow {
            addr: addr.parse().unwrap(),
            port,
            pid,
        };
        let rows = [
            row("10.0.0.2", 5000, 1),
            row("192.168.1.5", 5000, 2),
            row("0.0.0.0", 6000, 3),
        ];
        assert_eq!(pick_owner(&rows, "10.0.0.2:5000".parse().unwrap()), Some(1));
        assert_eq!(
            pick_owner(&rows, "192.168.1.5:5000".parse().unwrap()),
            Some(2)
        );
        // Bound to every address: any local address names it.
        assert_eq!(pick_owner(&rows, "10.0.0.2:6000".parse().unwrap()), Some(3));
        // Another address on a shared port is not guessed.
        assert_eq!(pick_owner(&rows, "172.16.0.1:5000".parse().unwrap()), None);
        // An unspecified IPv4 row does not own an IPv6 flow.
        assert_eq!(pick_owner(&rows, "[fd00::2]:6000".parse().unwrap()), None);
        assert_eq!(pick_owner(&rows, "10.0.0.2:7000".parse().unwrap()), None);
    }

    fn row(addr: &str, port: u16, pid: u32) -> OwnerRow {
        OwnerRow {
            addr: addr.parse().unwrap(),
            port,
            pid,
        }
    }

    #[test]
    fn two_owners_of_one_udp_port_are_nobodys() {
        // mDNS: a browser and a launcher both bind 0.0.0.0:5353.
        let rows = [row("0.0.0.0", 5353, 10), row("0.0.0.0", 5353, 11)];
        let local = "198.18.0.1:5353".parse().unwrap();
        assert_eq!(pick_row(&rows, local), Pick::Ambiguous);
        assert_eq!(pick_owner(&rows, local), None);
        // The same pid twice is one owner.
        let twice = [row("0.0.0.0", 5353, 10), row("0.0.0.0", 5353, 10)];
        assert_eq!(pick_owner(&twice, local), Some(10));
    }

    #[test]
    fn tcp_rows_sharing_a_local_port_are_nobodys() {
        let rows = [row("198.18.0.1", 50000, 20), row("198.18.0.1", 50000, 21)];
        assert_eq!(pick_owner(&rows, "198.18.0.1:50000".parse().unwrap()), None);
        // An exact owner decides before the wildcard ones are looked at.
        let mixed = [
            row("198.18.0.1", 50000, 20),
            row("0.0.0.0", 50000, 21),
            row("0.0.0.0", 50000, 22),
        ];
        assert_eq!(
            pick_owner(&mixed, "198.18.0.1:50000".parse().unwrap()),
            Some(20)
        );
    }

    fn socket(local: &str, remote: &str, owner: u32) -> Socket {
        Socket {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            owner,
        }
    }

    #[test]
    fn the_far_end_tells_two_sockets_of_one_port_apart() {
        let far = Some("203.0.113.7:443".parse().unwrap());
        let local = "10.0.0.2:5000".parse().unwrap();
        let sockets = [
            socket("10.0.0.2:5000", "203.0.113.7:443", 1),
            socket("10.0.0.2:5000", "198.51.100.1:443", 2),
            socket("0.0.0.0:5000", "0.0.0.0:0", 3),
        ];
        assert_eq!(choose(&sockets, local, far), Some(1));
        // One connected elsewhere did not send it: the unconnected one did.
        assert_eq!(choose(&sockets[1..], local, far), Some(3));
        // A mapped far end is the same far end.
        let mapped = [socket(
            "[::ffff:10.0.0.2]:5000",
            "[::ffff:203.0.113.7]:443",
            4,
        )];
        assert_eq!(choose(&mapped, local, far), Some(4));
        // Without a far end the address alone decides.
        assert_eq!(choose(&sockets[..2], local, None), None);
        assert_eq!(choose(&sockets[..1], local, None), Some(1));
    }

    #[test]
    fn a_dual_stack_socket_is_found_in_the_v6_table() {
        let local: SocketAddrV4 = "198.18.0.1:50000".parse().unwrap();
        // TCP: the row names the mapped address.
        let tcp = [row("::ffff:198.18.0.1", 50000, 30), row("::", 50000, 31)];
        assert_eq!(pick_dual_stack(&tcp, local), Pick::One(30));
        // UDP: bound to `::`.
        let udp = [row("::", 50000, 32)];
        assert_eq!(pick_dual_stack(&udp, local), Pick::One(32));
        // Two at the matching tier: nobody. Another port or address: a miss.
        let two = [row("::", 50000, 32), row("::", 50000, 33)];
        assert_eq!(pick_dual_stack(&two, local), Pick::Ambiguous);
        let other = [row("::ffff:10.0.0.9", 50000, 34), row("::", 50001, 35)];
        assert_eq!(pick_dual_stack(&other, local), Pick::Miss);
    }

    #[cfg(windows)]
    #[test]
    fn a_process_finds_its_own_executable_by_a_tcp_and_a_udp_port() {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        let own = std::env::current_exe().unwrap();
        let same = |found: &super::OwnerImage| {
            assert_eq!(found.pid, std::process::id());
            assert!(
                found.path.eq_ignore_ascii_case(&own.to_string_lossy())
                    || std::fs::canonicalize(&found.path).ok() == std::fs::canonicalize(&own).ok(),
                "{} is not {}",
                found.path,
                own.display()
            );
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let found = find_owner(false, client.local_addr().unwrap(), None)
            .unwrap()
            .unwrap();
        same(&found);

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let found = find_owner(true, socket.local_addr().unwrap(), None)
            .unwrap()
            .unwrap();
        same(&found);

        let socket6 = UdpSocket::bind("[::1]:0").unwrap();
        let found = find_owner(true, socket6.local_addr().unwrap(), None)
            .unwrap()
            .unwrap();
        same(&found);

        drop(socket);
        assert!(find_owner(true, "127.0.0.1:1".parse().unwrap(), None)
            .unwrap()
            .is_none());
    }
}
