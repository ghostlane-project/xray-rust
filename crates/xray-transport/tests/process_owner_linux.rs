//! The owner of real sockets on Linux: of this process and of a child.
#![cfg(target_os = "linux")]

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use xray_transport::process_owner::{find_owner, OwnerImage};

/// A child holds every socket of ours until its own program begins, so while
/// one is started the owner of a socket may be either.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn own(found: Option<OwnerImage>) {
    let found = found.expect("the socket is ours");
    assert_eq!(found.pid, std::process::id());
    let exe = std::env::current_exe().unwrap();
    assert_eq!(found.path, exe.to_string_lossy());
}

/// A listener on `at`, and a connection to it from `to`.
fn connected(at: &str, to: &str) -> (TcpListener, TcpStream) {
    let listener = TcpListener::bind(at).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stream = TcpStream::connect(format!("{to}:{port}")).unwrap();
    (listener, stream)
}

/// The address a flow is seen with: IPv4 where the socket's is a mapped one.
fn flow(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

#[test]
fn a_tcp_connection_is_found_with_and_without_its_far_end() {
    let _alone = alone();
    for (at, to) in [
        ("127.0.0.1:0", "127.0.0.1"),
        ("[::1]:0", "[::1]"),
        // IPv4 over an IPv6 socket.
        ("127.0.0.1:0", "[::ffff:127.0.0.1]"),
    ] {
        let (_listener, stream) = connected(at, to);
        let local = flow(stream.local_addr().unwrap());
        let far = flow(stream.peer_addr().unwrap());
        own(find_owner(false, local, Some(far)).unwrap());
        own(find_owner(false, local, None).unwrap());
    }
}

#[test]
fn a_udp_socket_is_found_bound_and_wildcard() {
    let _alone = alone();
    for (bound, asked) in [
        ("127.0.0.1:0", "127.0.0.1"),
        ("0.0.0.0:0", "127.0.0.1"),
        ("[::1]:0", "[::1]"),
        ("[::]:0", "[::1]"),
        // A dual-stack socket that sends IPv4.
        ("[::]:0", "127.0.0.1"),
    ] {
        let socket = UdpSocket::bind(bound).unwrap();
        let port = socket.local_addr().unwrap().port();
        let local: SocketAddr = format!("{asked}:{port}").parse().unwrap();
        let far: SocketAddr = format!("{asked}:9").parse().unwrap();
        own(find_owner(true, local, Some(far)).unwrap());
        own(find_owner(true, local, None).unwrap());
    }
}

#[test]
fn a_connected_udp_socket_is_found_by_its_far_end() {
    let _alone = alone();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect("127.0.0.1:9").unwrap();
    let local = socket.local_addr().unwrap();
    own(find_owner(true, local, Some("127.0.0.1:9".parse().unwrap())).unwrap());
    // It cannot have sent a flow that goes elsewhere.
    let elsewhere = Some("127.0.0.1:10".parse().unwrap());
    assert_eq!(find_owner(true, local, elsewhere).unwrap(), None);
}

/// A program that only holds the socket it was given as its standard input.
struct Sleeper(Child);

impl Sleeper {
    fn holding(socket: impl Into<OwnedFd>) -> Self {
        let child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::from(socket.into()))
            .spawn()
            .unwrap();
        Self(child)
    }

    fn found(&self, found: Option<OwnerImage>) {
        let found = found.expect("the socket is the child's");
        assert_eq!(found.pid, self.0.id());
        let sleep = std::fs::canonicalize("/bin/sleep").unwrap();
        assert_eq!(found.path, sleep.to_string_lossy());
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_childs_sockets_are_the_childs() {
    let _alone = alone();
    let (_listener, stream) = connected("127.0.0.1:0", "127.0.0.1");
    let (local, far) = (stream.local_addr().unwrap(), stream.peer_addr().unwrap());
    // The test's own copy is closed once the child holds it.
    let child = Sleeper::holding(stream);
    child.found(find_owner(false, local, Some(far)).unwrap());
    // Found last for the uid, it is tried first.
    child.found(find_owner(false, local, None).unwrap());

    let socket = UdpSocket::bind("[::]:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let child = Sleeper::holding(socket);
    let local: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    child.found(find_owner(true, local, None).unwrap());
}

#[test]
fn a_port_nobody_has_has_no_owner() {
    let local = "127.0.0.1:1".parse().unwrap();
    assert_eq!(find_owner(false, local, None).unwrap(), None);
    assert_eq!(find_owner(true, local, None).unwrap(), None);
}

/// The time of one lookup with some 300 processes around. By hand:
/// `-- --ignored --nocapture one_lookup`.
#[test]
#[ignore = "a measurement, run by hand"]
fn one_lookup_with_many_processes_around() {
    let _alone = alone();
    // The one looked for is the oldest of them: the worst the walk does.
    let (_listener, stream) = connected("127.0.0.1:0", "127.0.0.1");
    let (local, far) = (stream.local_addr().unwrap(), stream.peer_addr().unwrap());
    let first = Sleeper::holding(stream);
    let (_other, stream) = connected("127.0.0.1:0", "127.0.0.1");
    let (other_local, other_far) = (stream.local_addr().unwrap(), stream.peer_addr().unwrap());
    let second = Sleeper::holding(stream);
    let _others: Vec<Sleeper> = (0..300)
        .map(|_| Sleeper::holding(std::fs::File::open("/dev/null").unwrap()))
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let around = std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().parse::<u32>().is_ok())
        .count();
    let timed = |local, far, owner: &Sleeper| {
        let start = Instant::now();
        owner.found(find_owner(false, local, Some(far)).unwrap());
        start.elapsed()
    };
    let (mut walked, mut remembered) = (Vec::new(), Vec::new());
    for _ in 0..50 {
        // Each forgets the other, so the first of a pair walks.
        walked.push(timed(local, far, &first));
        remembered.push(timed(local, far, &first));
        walked.push(timed(other_local, other_far, &second));
    }
    walked.sort_unstable();
    remembered.sort_unstable();
    println!(
        "{around} processes: walk median {:?}, worst {:?}; remembered median {:?}",
        walked[walked.len() / 2],
        walked[walked.len() - 1],
        remembered[remembered.len() / 2]
    );
}
