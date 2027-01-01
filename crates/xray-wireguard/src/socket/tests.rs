use super::*;
use std::{future::poll_fn, net::Ipv4Addr, time::Duration};
use tokio::time::timeout;

const ANY: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);

async fn socket() -> (Socket, SocketAddr) {
    let socket = UdpSocket::bind(ANY).await.unwrap();
    socket.writable().await.unwrap();
    let address = socket.local_addr().unwrap();
    (Socket::new(socket), address)
}

/// `count` datagrams of `size` bytes and a last one of `last`, each of which
/// says which it is.
fn batch(count: usize, size: usize, last: usize) -> Vec<u8> {
    let mut batch = Vec::new();
    for index in 0..count {
        batch.extend(std::iter::repeat_n(index as u8, size));
    }
    batch.extend(std::iter::repeat_n(count as u8, last));
    batch
}

/// What comes to `socket`, one datagram after another.
async fn read(socket: &Socket, inbox: &mut Inbox) -> Vec<Vec<u8>> {
    let read = poll_fn(|cx| socket.poll_receive(cx, inbox));
    let read = timeout(Duration::from_secs(5), read).await;
    read.expect("nothing came").unwrap();
    let (came, memory) = inbox.came();
    let batches = came
        .iter()
        .map(|came| (came.at..came.at + came.len, came.size));
    batches
        .flat_map(|(place, size)| memory[place].chunks(size).map(<[u8]>::to_vec))
        .collect()
}

#[tokio::test]
async fn a_batch_arrives_as_the_datagrams_it_is_made_of() {
    let receiver = UdpSocket::bind(ANY).await.unwrap();
    let to = receiver.local_addr().unwrap();
    let (socket, _) = socket().await;
    let cuts = socket.cuts.load(Ordering::Relaxed);
    // More than the kernel cuts at once, by their number and by their bytes.
    for (count, size, last) in [(1, 90, 0), (5, 1452, 77), (100, 96, 96), (60, 1452, 1)] {
        let batch = batch(count, size, last);
        assert_eq!(socket.try_send(&batch, size, to), batch.len());
        let mut datagram = vec![0; 65_536];
        for expected in batch.chunks(size) {
            let read = timeout(Duration::from_secs(5), receiver.recv(&mut datagram));
            let length = read.await.expect("a datagram is missing").unwrap();
            assert!(
                datagram[..length] == *expected,
                "{length}, {}",
                expected.len()
            );
        }
        assert_eq!(socket.cuts.load(Ordering::Relaxed), cuts, "a refusal");
    }
}

/// A socket without checksums is one the kernel cuts nothing for: every
/// datagram arrives all the same, and it is not asked again.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn a_system_that_does_not_cut_is_asked_once() {
    use std::os::fd::AsRawFd;
    let receiver = UdpSocket::bind(ANY).await.unwrap();
    let to = receiver.local_addr().unwrap();
    let (socket, _) = socket().await;
    let on: libc::c_int = 1;
    // SAFETY: the option's value is an int, which lives for the call.
    let set = unsafe {
        libc::setsockopt(
            socket.inner().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NO_CHECK,
            (&raw const on).cast(),
            4,
        )
    };
    assert_eq!(set, 0);
    let cuts = || socket.cuts.load(Ordering::Relaxed);
    assert_eq!(cuts(), CUTS, "this test needs a kernel that cuts");
    for _ in 0..2 {
        let batch = batch(9, 1000, 10);
        assert_eq!(socket.try_send(&batch, 1000, to), batch.len());
        assert_eq!(cuts(), 1);
        let mut datagram = [0; 2000];
        for expected in batch.chunks(1000) {
            let read = timeout(Duration::from_secs(5), receiver.recv(&mut datagram));
            let length = read.await.expect("a datagram is missing").unwrap();
            assert!(datagram[..length] == *expected);
        }
    }
}

#[tokio::test]
async fn a_batch_the_kernel_put_together_is_read_as_its_datagrams() {
    let (sender, from) = socket().await;
    let (receiver, to) = socket().await;
    let mut inbox = Inbox::new(4);
    let batch = batch(9, 1452, 100);
    assert_eq!(sender.try_send(&batch, 1452, to), batch.len());
    let mut came = Vec::new();
    while came.len() < 10 {
        came.extend(read(&receiver, &mut inbox).await);
        assert!(inbox.came().0.iter().all(|came| came.from == from));
    }
    let expected: Vec<_> = batch.chunks(1452).map(<[u8]>::to_vec).collect();
    assert!(came == expected, "the last one is short");
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert_eq!(inbox.came().0.len(), 1, "it came in one piece");
}

#[tokio::test]
async fn more_than_is_read_at_once_waits_for_the_next_time() {
    let sender = UdpSocket::bind(ANY).await.unwrap();
    let (receiver, to) = socket().await;
    for slots in [1, 8] {
        let mut inbox = Inbox::new(slots);
        // Of different sizes, which no kernel puts together.
        for size in 1..=20 {
            sender.send_to(&vec![size as u8; size], to).await.unwrap();
        }
        let mut came = Vec::new();
        while came.len() < 20 {
            let read = read(&receiver, &mut inbox).await;
            assert!(!read.is_empty() && read.len() <= slots);
            assert_eq!(inbox.is_full(), read.len() == slots);
            came.extend(read);
        }
        let sizes: Vec<_> = came.iter().map(Vec::len).collect();
        assert_eq!(sizes, (1..=20).collect::<Vec<_>>());
        // Nothing is left, and the next one is noticed.
        let mut next = Box::pin(poll_fn(|cx| receiver.poll_receive(cx, &mut inbox)));
        let waited = timeout(Duration::from_millis(20), next.as_mut()).await;
        assert!(waited.is_err());
        sender.send_to(b"next", to).await.unwrap();
        timeout(Duration::from_secs(5), next)
            .await
            .expect("it was not noticed")
            .unwrap();
        assert_eq!(inbox.came().0[0].len, 4);
        inbox.rest();
        assert!(inbox.bytes().is_empty());
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn kernels_cut_since_4_18() {
    for (release, cuts) in [
        ("4.18.0", true),
        ("6.12.0-116.el10.x86_64", true),
        ("5.4.210-android12-9", true),
        ("4.14.186-27095505", false),
        ("3.18", false),
        ("", false),
        ("a kernel", false),
    ] {
        assert_eq!(system::is_4_18(release), cuts, "{release}");
    }
}

/// What one sender writes to a port comes to the socket beside, and all else
/// to the first one; both know from whom.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_socket_beside_has_what_its_sender_writes() {
    use socket2::{Domain, Type};
    use std::net::{IpAddr, Ipv6Addr};

    let v4 = (
        IpAddr::from(Ipv4Addr::LOCALHOST),
        Ipv4Addr::UNSPECIFIED.into(),
    );
    let v6 = (
        IpAddr::from(Ipv6Addr::LOCALHOST),
        Ipv6Addr::UNSPECIFIED.into(),
    );
    for (this, any) in [v4, v6] as [(IpAddr, IpAddr); 2] {
        let Ok(sender) = UdpSocket::bind((this, 0)).await else {
            continue; // A machine without IPv6.
        };
        let other = UdpSocket::bind((this, 0)).await.unwrap();
        let first = Socket::new(UdpSocket::bind((any, 0)).await.unwrap());
        let to = (this, first.inner().local_addr().unwrap().port());
        let from = sender.local_addr().unwrap();
        let open = |bind: SocketAddr| {
            let socket = socket2::Socket::new(Domain::for_address(bind), Type::DGRAM, None)?;
            socket.set_reuse_port(true)?;
            socket.set_nonblocking(true)?;
            socket.bind(&bind.into())?;
            Ok::<_, io::Error>(socket.into())
        };
        let beside = first.beside(from, open).unwrap();
        for (sender, reader) in [(&sender, &beside), (&other, &first), (&sender, &beside)] {
            sender.send_to(b"datagram", to).await.unwrap();
            let mut inbox = Inbox::new(4);
            assert_eq!(read(reader, &mut inbox).await, [b"datagram"]);
            assert_eq!(inbox.came().0[0].from, sender.local_addr().unwrap());
        }
        drop(beside);
        sender.send_to(b"later", to).await.unwrap();
        assert_eq!(read(&first, &mut Inbox::new(4)).await, [b"later"]);
    }
}
