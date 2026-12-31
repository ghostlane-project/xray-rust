//! `xray_core_serve_tunnel`: the tunnel is one end of a pair of sockets that
//! keep packets apart, as a system's does, and a second tunnel on the other
//! end stands for the system.
#![cfg(unix)]

use std::ffi::{CStr, CString};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::thread;
use std::time::{Duration, Instant};

use ghostlane_tunnel::device::{Descriptor, Framing};
use ghostlane_tunnel::{Options, Stream, Tunnel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::time::timeout;
use xray_ffi::{
    xray_core_free, xray_core_load_config_json, xray_core_new, xray_core_serve_tunnel,
    xray_core_start, xray_core_stop, xray_core_tunnel_traffic, xray_error_free, xray_error_message,
    XrayCoreHandle, XrayError, XrayStatus, XrayTunFdPacketFormat,
};

const PROGRAM: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const LIMIT: Duration = Duration::from_secs(20);
const RAW: i32 = XrayTunFdPacketFormat::RawIp as i32;
const UTUN: i32 = XrayTunFdPacketFormat::DarwinUtun as i32;

/// A core with this config, not started.
struct Core(*mut XrayCoreHandle);

impl Core {
    fn new(inbound: &str, port: u16) -> Self {
        let mut error = std::ptr::null_mut();
        let config = format!(
            r#"{{"inbounds":[{{"tag":"in","protocol":"{inbound}","listen":"127.0.0.1","port":0}}],
                "outbounds":[{{"protocol":"freedom","settings":{{"redirect":"127.0.0.1:{port}"}}}}]}}"#
        );
        let config = CString::new(config).unwrap();
        unsafe {
            let core = Self(xray_core_new(&mut error));
            let loaded = xray_core_load_config_json(core.0, config.as_ptr(), &mut error);
            assert_eq!(loaded, XrayStatus::Ok, "{}", words(error));
            core
        }
    }

    fn start(&self) {
        let mut error = std::ptr::null_mut();
        let started = unsafe { xray_core_start(self.0, &mut error) };
        assert_eq!(started, XrayStatus::Ok, "{}", words(error));
    }

    fn stop(&self) {
        let mut error = std::ptr::null_mut();
        let stopped = unsafe { xray_core_stop(self.0, &mut error) };
        assert_eq!(stopped, XrayStatus::Ok, "{}", words(error));
    }

    fn serve(&self, fd: i32, format: i32, mtu: u32) -> Result<(), (XrayStatus, String)> {
        let mut error = std::ptr::null_mut();
        match unsafe { xray_core_serve_tunnel(self.0, fd, format, mtu, &mut error) } {
            XrayStatus::Ok => Ok(()),
            status => Err((status, words(error))),
        }
    }

    fn traffic(&self) -> [u64; 3] {
        let (mut read, mut error) = ([u64::MAX; 3], std::ptr::null_mut());
        let [packets, sent, received] = &mut read;
        let status =
            unsafe { xray_core_tunnel_traffic(self.0, packets, sent, received, &mut error) };
        assert_eq!(status, XrayStatus::Ok, "{}", words(error));
        read
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        unsafe { xray_core_free(self.0) };
    }
}

/// What an error says; it is freed.
fn words(error: *mut XrayError) -> String {
    if error.is_null() {
        return String::new();
    }
    unsafe {
        let words = CStr::from_ptr(xray_error_message(error))
            .to_string_lossy()
            .into_owned();
        xray_error_free(error);
        words
    }
}

/// The system behind a tunnel, and the descriptor it gives away.
struct System {
    tunnel: Tunnel,
    kept: UnixDatagram,
    given: OwnedFd,
    runtime: Runtime,
}

impl System {
    fn new(framing: Framing) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (kept, given) = UnixDatagram::pair().unwrap();
        let _context = runtime.enter();
        let end = kept.try_clone().unwrap();
        let device = Descriptor::new(end.into(), framing, 1500).unwrap();
        let (tunnel, _) = Tunnel::new(Box::new(device), &Options::new(1500));
        let running = tunnel.clone();
        runtime.spawn(async move { running.run().await });
        drop(_context);
        Self {
            tunnel,
            kept,
            given: given.into(),
            runtime,
        }
    }

    /// A program's connection, and what the core made of it.
    fn connect(&self, listener: &TcpListener) -> (Stream, TcpStream) {
        let to = "203.0.113.7:443".parse().unwrap();
        let stream = self.runtime.block_on(async {
            timeout(LIMIT, self.tunnel.connect(PROGRAM, to))
                .await
                .expect("in time")
                .unwrap()
        });
        let (server, _) = listener.accept().unwrap();
        server.set_read_timeout(Some(LIMIT)).unwrap();
        (stream, server)
    }

    fn talk(&self, stream: &mut Stream, server: &mut TcpStream) {
        let data: Vec<u8> = (0..20_000).map(|index| (index % 251) as u8).collect();
        let mut came = vec![0; data.len()];
        self.runtime.block_on(async {
            timeout(LIMIT, stream.write_all(&data))
                .await
                .expect("in time")
                .unwrap();
        });
        server.read_exact(&mut came).unwrap();
        assert!(came == data);
        server.write_all(&came).unwrap();
        came.fill(0);
        self.runtime.block_on(async {
            timeout(LIMIT, stream.read_exact(&mut came))
                .await
                .expect("in time")
                .unwrap();
        });
        assert!(came == data);
    }
}

#[test]
fn a_running_core_takes_one_tunnel_after_another() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let core = Core::new("tun", listener.local_addr().unwrap().port());
    core.serve(-1, RAW, 1500).unwrap();
    core.start();
    assert_eq!(core.traffic(), [0; 3]);
    let mut last: Option<(Stream, TcpStream)> = None;
    for (format, framing) in [(RAW, Framing::None), (UTUN, Framing::Family)] {
        let system = System::new(framing);
        core.serve(system.given.as_raw_fd(), format, 1500).unwrap();
        let (mut stream, mut server) = system.connect(&listener);
        system.talk(&mut stream, &mut server);
        // Of this tunnel alone: 20,000 bytes there and back, and the headers.
        let [packets, sent, received] = core.traffic();
        assert!((14..60).contains(&packets), "{packets} packets");
        assert!((20_000..24_000).contains(&sent) && (20_000..24_000).contains(&received));
        // The connections of the one before are over.
        if let Some((_, mut before)) = last.replace((stream, server)) {
            assert_eq!(before.read(&mut [0; 1]).unwrap_or(0), 0);
        }
    }
}

#[test]
fn the_descriptor_stays_the_callers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let core = Core::new("tun", listener.local_addr().unwrap().port());
    let system = System::new(Framing::None);
    core.serve(system.given.as_raw_fd(), RAW, 1500).unwrap();
    core.start();
    let (mut stream, mut server) = system.connect(&listener);
    system.talk(&mut stream, &mut server);
    core.stop();
    let mut last = [0; 1];
    let end = system
        .runtime
        .block_on(async { timeout(LIMIT, stream.read(&mut last)).await });
    assert!(!matches!(end.expect("in time"), Ok(1..)));
    let given = UnixDatagram::from(system.given);
    // Still open, and with nobody else: once it is closed here, the system's
    // end has no other end.
    let from: SocketAddr = SocketAddr::new(PROGRAM, 1);
    let to = "203.0.113.7:53".parse().unwrap();
    system.tunnel.send_datagram(to, from, b"still").unwrap();
    given.set_nonblocking(false).unwrap();
    given.set_read_timeout(Some(LIMIT)).unwrap();
    let mut packet = [0; 1500];
    loop {
        let size = given.recv(&mut packet).unwrap();
        if packet[..size].ends_with(b"still") {
            break;
        }
    }
    drop(given);
    let began = Instant::now();
    while !matches!(system.kept.send(b"last"), Err(why) if why.kind() != ErrorKind::WouldBlock) {
        assert!(
            began.elapsed() < LIMIT,
            "a copy of the descriptor is left open"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn what_cannot_be_served_is_refused() {
    let system = System::new(Framing::None);
    let fd = system.given.as_raw_fd();
    let core = Core::new("tun", 9);
    for (fd, format, mtu, why) in [
        (fd, RAW, 1279, "MTU"),
        (fd, RAW, 65536, "MTU"),
        (fd, 2, 1500, "packet format"),
    ] {
        let (status, said) = core.serve(fd, format, mtu).unwrap_err();
        assert_eq!(status, XrayStatus::InvalidArgument);
        assert!(said.contains(why), "{said}");
    }
    let (status, said) = core.serve(i32::MAX, RAW, 1500).unwrap_err();
    assert_eq!(status, XrayStatus::RuntimeError);
    assert!(said.contains("the tunnel's fd"), "{said}");
    core.start();
    core.serve(fd, RAW, 1500).unwrap();
    core.stop();
    let (status, said) = core.serve(fd, RAW, 1500).unwrap_err();
    assert_eq!(
        (status, said.as_str()),
        (XrayStatus::RuntimeError, "the core has stopped")
    );

    // Nothing was said before the start.
    let late = Core::new("tun", 9);
    late.start();
    assert_eq!(
        late.serve(fd, RAW, 1500).unwrap_err().0,
        XrayStatus::RuntimeError
    );
    // Nobody would serve it.
    let other = Core::new("socks", 9);
    let (_, said) = other.serve(-1, RAW, 1500).unwrap_err();
    assert!(said.contains("tun inbound"), "{said}");

    let mut error = std::ptr::null_mut();
    unsafe {
        let null = std::ptr::null_mut();
        let status = xray_core_serve_tunnel(null, fd, RAW, 1500, &mut error);
        assert_eq!(
            (status, words(error).is_empty()),
            (XrayStatus::NullArgument, false)
        );
        error = std::ptr::null_mut();
        let mut sent = 1;
        let (none, out) = (std::ptr::null_mut(), &mut sent);
        let status = xray_core_tunnel_traffic(null, none, out, none, &mut error);
        assert_eq!(
            (status, words(error).is_empty()),
            (XrayStatus::NullArgument, false)
        );
        assert_eq!(sent, 0);
        error = std::ptr::null_mut();
        let empty = Core(xray_core_new(&mut error));
        assert_eq!(
            empty.serve(fd, RAW, 1500).unwrap_err().0,
            XrayStatus::CoreNotLoaded
        );
    }
}

/// A tunnel that the system made, as a phone's hands it over: whole packets
/// behind a plain descriptor.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod system {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::FromRawFd;
    use std::process::Command;

    const PROGRAMS: &str = "10.99.0.1";
    const OUTSIDE: &str = "203.0.113.7";

    #[cfg(target_os = "linux")]
    fn interface() -> (OwnedFd, String, i32) {
        use std::os::fd::IntoRawFd;
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .unwrap();
        // SAFETY: the kernel's structure is one of plain numbers; the call
        // reads and writes it and nothing else.
        let request = unsafe {
            let mut request: libc::ifreq = std::mem::zeroed();
            request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
            let done = libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request);
            assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
            request
        };
        // SAFETY: the kernel ends the name with a zero, and the descriptor is
        // the file's, which lets go of it.
        unsafe {
            let name = CStr::from_ptr(request.ifr_name.as_ptr())
                .to_str()
                .unwrap()
                .to_owned();
            (OwnedFd::from_raw_fd(file.into_raw_fd()), name, RAW)
        }
    }

    #[cfg(target_os = "macos")]
    fn interface() -> (OwnedFd, String, i32) {
        const CONTROL: &[u8] = b"com.apple.net.utun_control";
        // SAFETY: the structures are of plain numbers and as large as the
        // calls are told; the descriptor is new and nobody else's.
        unsafe {
            let file = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
            assert!(file >= 0, "{}", std::io::Error::last_os_error());
            let file = OwnedFd::from_raw_fd(file);
            let mut info: libc::ctl_info = std::mem::zeroed();
            for (to, from) in info.ctl_name.iter_mut().zip(CONTROL) {
                *to = *from as libc::c_char;
            }
            assert_eq!(
                libc::ioctl(file.as_raw_fd(), libc::CTLIOCGINFO, &mut info),
                0
            );
            let mut address: libc::sockaddr_ctl = std::mem::zeroed();
            let size = std::mem::size_of::<libc::sockaddr_ctl>();
            address.sc_len = size as libc::c_uchar;
            address.sc_family = libc::AF_SYSTEM as libc::c_uchar;
            address.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
            address.sc_id = info.ctl_id;
            let made = libc::connect(file.as_raw_fd(), (&raw const address).cast(), size as u32);
            assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
            let mut name = [0; libc::IFNAMSIZ];
            let mut size = name.len() as libc::socklen_t;
            let (level, option) = (libc::SYSPROTO_CONTROL, libc::UTUN_OPT_IFNAME);
            let read = libc::getsockopt(
                file.as_raw_fd(),
                level,
                option,
                name.as_mut_ptr().cast(),
                &mut size,
            );
            assert_eq!(read, 0, "{}", std::io::Error::last_os_error());
            let name = CStr::from_ptr(name.as_ptr()).to_str().unwrap().to_owned();
            (file, name, UTUN)
        }
    }

    fn there(name: &str) -> bool {
        let name = CString::new(name).unwrap();
        // SAFETY: a string that ends, and lives until the call returns.
        unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
    }

    fn run(line: String) {
        let mut words = line.split(' ');
        let done = Command::new(words.next().unwrap())
            .args(words)
            .status()
            .unwrap();
        assert!(done.success(), "{line}");
    }

    fn up(name: &str, mtu: u32) {
        if cfg!(target_os = "linux") {
            run(format!("ip link set {name} mtu {mtu} up"));
            run(format!("ip addr add {PROGRAMS}/32 dev {name}"));
            run(format!(
                "ip route add 203.0.113.0/24 dev {name} src {PROGRAMS}"
            ));
        } else {
            run(format!(
                "ifconfig {name} inet {PROGRAMS} 10.99.0.2 mtu {mtu} up"
            ));
            run(format!(
                "route -q -n add -inet 203.0.113.0/24 -interface {name}"
            ));
        }
    }

    /// Serves who comes: as many bytes as asked for either way.
    fn serve(mut stream: TcpStream) -> std::io::Result<()> {
        let mut buffer = vec![0; 256 * 1024];
        let mut ask = [0; 9];
        loop {
            stream.read_exact(&mut ask)?;
            let mut left = u64::from_be_bytes(ask[1..].try_into().unwrap());
            while left > 0 {
                let size = left.min(buffer.len() as u64) as usize;
                if ask[0] == b'd' {
                    stream.write_all(&buffer[..size])?;
                } else {
                    stream.read_exact(&mut buffer[..size])?;
                }
                left -= size as u64;
            }
            if ask[0] == b'u' {
                stream.write_all(b"!")?;
            }
        }
    }

    fn ask(stream: &mut TcpStream, what: u8, size: u64) {
        let mut buffer = vec![7; 256 * 1024];
        let mut ask = [0; 9];
        ask[0] = what;
        ask[1..].copy_from_slice(&size.to_be_bytes());
        stream.write_all(&ask).unwrap();
        let mut left = size;
        while left > 0 {
            let now = left.min(buffer.len() as u64) as usize;
            if what == b'd' {
                stream.read_exact(&mut buffer[..now]).unwrap();
            } else {
                stream.write_all(&buffer[..now]).unwrap();
            }
            left -= now as u64;
        }
        if what == b'u' {
            stream.read_exact(&mut buffer[..1]).unwrap();
        }
    }

    /// What the processor worked for this process so far, in seconds.
    fn worked() -> f64 {
        // SAFETY: a structure of plain numbers that the call fills.
        let used = unsafe {
            let mut used: libc::rusage = std::mem::zeroed();
            assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut used), 0);
            used
        };
        let seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1e6;
        seconds(used.ru_utime) + seconds(used.ru_stime)
    }

    /// `TUNNEL_MTUS` names the MTUs, and `TUNNEL_MIB` how much is carried each
    /// way: more of it, in a release build, is a measurement.
    #[test]
    #[ignore = "makes an interface and routes, which root alone can"]
    fn programs_that_know_of_nothing_get_through() {
        let from_env = |name: &str| std::env::var(name).ok();
        let mtus = from_env("TUNNEL_MTUS").unwrap_or("1500,9000".into());
        let size = from_env("TUNNEL_MIB").map_or(32, |mib| mib.parse().unwrap()) << 20;
        // A port that is free for both, as the core sends both to one.
        let (listener, echo) = (0..100)
            .find_map(|_| {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let echo = UdpSocket::bind(listener.local_addr().unwrap()).ok()?;
                Some((listener, echo))
            })
            .expect("a port");
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming() {
                thread::spawn(move || serve(stream.unwrap()));
            }
        });
        thread::spawn(move || {
            let mut buffer = [0; 65536];
            loop {
                let (size, from) = echo.recv_from(&mut buffer).unwrap();
                echo.send_to(&buffer[..size], from).unwrap();
            }
        });
        let core = Core::new("tun", port);
        core.serve(-1, RAW, 1500).unwrap();
        core.start();
        let mut last: Option<String> = None;
        for mtu in mtus.split(',').map(|mtu| mtu.parse().unwrap()) {
            let (given, name, format) = interface();
            core.serve(given.as_raw_fd(), format, mtu).unwrap();
            // The core has one of its own, and lets go of the last tunnel's:
            // with that its interface goes, and the routes to it.
            drop(given);
            if let Some(last) = last.replace(name.clone()) {
                let began = Instant::now();
                while there(&last) {
                    assert!(began.elapsed() < LIMIT, "{last} is still there");
                    thread::sleep(Duration::from_millis(20));
                }
            }
            up(&name, mtu);
            let open = || {
                let to = (OUTSIDE, 443);
                let stream = TcpStream::connect(to).unwrap();
                stream.set_read_timeout(Some(LIMIT)).unwrap();
                assert_eq!(stream.local_addr().unwrap().ip().to_string(), PROGRAMS);
                stream
            };
            for (what, word) in [(b'd', "down"), (b'u', "up")] {
                let mut stream = open();
                ask(&mut stream, what, 1 << 20);
                let (began, before) = (Instant::now(), worked());
                ask(&mut stream, what, size);
                let (took, cost) = (began.elapsed().as_secs_f64(), worked() - before);
                let gigabytes = size as f64 / 1e9;
                println!(
                    "mtu {mtu:5} {word:4} {:6.2} Gbit/s, the processor {:.2} s/GB for both ends and the tunnel",
                    gigabytes * 8.0 / took,
                    cost / gigabytes,
                );
            }
            let many: Vec<_> = (0..40)
                .map(|at| {
                    let mut stream = open();
                    let what = if at % 2 == 0 { b'd' } else { b'u' };
                    thread::spawn(move || ask(&mut stream, what, 2 << 20))
                })
                .collect();
            for one in many {
                one.join().unwrap();
            }
            let program = UdpSocket::bind((PROGRAMS, 0)).unwrap();
            program.set_read_timeout(Some(LIMIT)).unwrap();
            for size in [1, 512, 1400, 5000] {
                let datagram = vec![size as u8; size];
                program.send_to(&datagram, (OUTSIDE, 53)).unwrap();
                let mut came = [0; 65536];
                let (read, from) = program.recv_from(&mut came).unwrap();
                assert_eq!(
                    (from.ip().to_string(), from.port()),
                    (OUTSIDE.to_owned(), 53)
                );
                assert!(came[..read] == datagram, "{read} of {size} bytes");
            }
            let [_, sent, received] = core.traffic();
            assert!(
                sent > size && received > size,
                "{sent} and {received} of {size}"
            );
        }
    }
}
